"""SPbGU dorm booking - PostgreSQL-backed API, no preview or mocked records."""
from __future__ import annotations

import base64
import csv
import calendar
from datetime import date, datetime, time as datetime_time, timedelta, timezone
from decimal import Decimal, ROUND_HALF_UP
import hashlib
import hmac
import io
import json
import logging
import math
import os
import re
from pathlib import Path
import secrets
import zipfile
from urllib.parse import urlsplit
from contextvars import ContextVar
from time import perf_counter
from threading import Lock
import time
import uuid
import urllib.request
import urllib.error
from typing import Any, Optional, Literal
from zoneinfo import ZoneInfo

from fastapi import FastAPI, BackgroundTasks, Depends, HTTPException, Request, Response, UploadFile, File, Form
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware
from dotenv import load_dotenv
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session
import s3_storage
import one_c_sync
from gpb_callback_diagnostics import CallbackDiagnostics, bank_fingerprint
from gpb import GPBClient, BankError, minor_units, bank_outcome, full_release_confirmed, partial_release_detected, TOKEN_RE, ORDER_RE, cancellation_seconds, MAX_CANCELLATION_HOURS, DEFAULT_CANCELLATION_HOURS, MIN_CANCELLATION_HOURS

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / '.env')
GPB = GPBClient()


def require_env(name):
    value = os.environ.get(name)
    if value is None:
        raise RuntimeError('Не задана переменная %s в backend/.env' % name)
    return value


DATABASE_URL = require_env('DATABASE_URL')
SECRET_KEY = require_env('SECRET_KEY')
APP_ENV = require_env('APP_ENV').strip().lower()
if APP_ENV not in ('development', 'test', 'production'):
    raise RuntimeError('APP_ENV должен быть development, test или production')
CORS_ORIGINS = [item.strip() for item in require_env('CORS_ORIGINS').split(',') if item.strip()]
# Optional detailed audit of authenticated reads; ordinary access logs remain enabled.
AUDIT_LOG_READS = os.environ.get('AUDIT_LOG_READS', 'false').lower() in ('1','true','yes')
PRIMARY_ORGANIZATION_ID = int(os.environ.get('PRIMARY_ORGANIZATION_ID') or 0)
OFDATA_API_KEY = os.environ.get('OFDATA_API_KEY', '').strip()
OFDATA_TIMEOUT_SECONDS = float(os.environ.get('OFDATA_TIMEOUT_SECONDS', '8'))
ONEC_CONNECTOR_SECRET = os.environ.get('ONEC_CONNECTOR_SECRET', '').strip()
ONEC_CONNECTOR_ORGANIZATION_ID = int(os.environ.get('ONEC_CONNECTOR_ORGANIZATION_ID') or 0)
ONEC_CONNECTOR_ACTOR_USER_ID = int(os.environ.get('ONEC_CONNECTOR_ACTOR_USER_ID') or 0)
ONEC_EVENT_RECEIVER_URL = os.environ.get('ONEC_EVENT_RECEIVER_URL', 'http://127.0.0.1:8081/api/system-events').strip()
ONEC_EVENT_RECEIVER_TOKEN = os.environ.get('ONEC_EVENT_RECEIVER_TOKEN', '').strip()
ONEC_EVENT_RECEIVER_TIMEOUT = max(0.5, min(float(os.environ.get('ONEC_EVENT_RECEIVER_TIMEOUT', '3')), 10.0))
COOKIE = require_env('COOKIE_NAME')
CSRF_COOKIE = COOKIE + '_csrf'
COOKIE_SECURE = require_env('COOKIE_SECURE').lower() in ('1', 'true', 'yes')
COOKIE_SAMESITE = require_env('COOKIE_SAMESITE').strip().lower()
SESSION_TTL = int(require_env('SESSION_TTL_SECONDS'))
ALLOWED_HOSTS = [item.strip().lower() for item in os.environ.get('ALLOWED_HOSTS', '').split(',') if item.strip()]
if not 300 <= SESSION_TTL <= 604800:
    raise RuntimeError('SESSION_TTL_SECONDS должен быть от 300 до 604800 секунд')
if COOKIE_SAMESITE not in ('lax', 'strict', 'none'):
    raise RuntimeError('COOKIE_SAMESITE должен быть lax, strict или none')
if COOKIE_SAMESITE == 'none' and not COOKIE_SECURE:
    raise RuntimeError('COOKIE_SECURE=true обязателен при COOKIE_SAMESITE=none')
if '*' in CORS_ORIGINS:
    raise RuntimeError('CORS_ORIGINS не должен содержать wildcard при работе с cookie')
if APP_ENV == 'production':
    if not COOKIE_SECURE:
        raise RuntimeError('В production необходимо установить COOKIE_SECURE=true')
    if not ALLOWED_HOSTS:
        raise RuntimeError('В production необходимо задать ALLOWED_HOSTS')
    if '*' in ALLOWED_HOSTS or any(host in ('localhost', '127.0.0.1', '0.0.0.0') for host in ALLOWED_HOSTS):
        raise RuntimeError('В production ALLOWED_HOSTS должен содержать только реальные домены сервиса')
    if any(marker in SECRET_KEY.lower() for marker in ('replace-this', 'change-me', 'example', 'your-secret')):
        raise RuntimeError('В production необходимо заменить демонстрационный SECRET_KEY на случайный секрет')
    if 'CHANGE_ME' in DATABASE_URL or 'postgres:postgres@' in DATABASE_URL:
        raise RuntimeError('В production необходимо заменить демонстрационные реквизиты DATABASE_URL')
    if not CORS_ORIGINS:
        raise RuntimeError('В production необходимо задать точные CORS_ORIGINS')
    for origin in CORS_ORIGINS:
        parsed_origin = urlsplit(origin)
        if parsed_origin.scheme != 'https' or not parsed_origin.netloc or parsed_origin.hostname in ('localhost', '127.0.0.1'):
            raise RuntimeError('В production CORS_ORIGINS должен содержать только точные HTTPS-origin')
FRONTEND_DIST = Path(require_env('FRONTEND_DIST')).expanduser()
if not FRONTEND_DIST.is_absolute():
    FRONTEND_DIST = (ROOT / FRONTEND_DIST).resolve()
MEDIA_DIR = Path(require_env('MEDIA_DIR')).expanduser()
if not MEDIA_DIR.is_absolute():
    MEDIA_DIR = (ROOT / MEDIA_DIR).resolve()
MEDIA_DIR.mkdir(parents=True, exist_ok=True)
MAX_UPLOAD_BYTES = int(require_env('MAX_UPLOAD_MB')) * 1024 * 1024
MAX_IMPORT_ROWS = int(require_env('MAX_IMPORT_ROWS'))
if len(SECRET_KEY) < 32:
    raise RuntimeError('SECRET_KEY должен содержать минимум 32 символа')
serializer = URLSafeTimedSerializer(SECRET_KEY, salt='dorm-mvp-auth-v1')
engine = None
logger = logging.getLogger("dorm_booking")

class UploadSizeLimitMiddleware:
    """Bound multipart request bodies before Starlette spools uploaded files to disk."""
    def __init__(self, app):
        self.app = app
        self.limits = {
            '/api/admin/beds/import': MAX_UPLOAD_BYTES + 1024 * 1024,
            '/api/admin/inventory/reconcile/preview': MAX_UPLOAD_BYTES + 1024 * 1024,
            '/api/admin/users/import': MAX_UPLOAD_BYTES + 1024 * 1024,
            '/api/admin/users/import-settlement': MAX_UPLOAD_BYTES + 1024 * 1024,
            '/api/admin/media': MAX_UPLOAD_BYTES + 1024 * 1024,
            '/api/admin/organization/logo': MAX_UPLOAD_BYTES + 1024 * 1024,
            '/api/roommates/me': 6 * 1024 * 1024 + 1024 * 1024,
        }

    async def __call__(self, scope, receive, send):
        if scope.get('type') != 'http' or scope.get('method') not in ('POST', 'PUT', 'PATCH'):
            await self.app(scope, receive, send)
            return
        path = scope.get('path', '')
        limit = self.limits.get(path)
        if limit is None and path.startswith('/api/admin/partners/') and path.endswith('/contract'):
            limit = PARTNER_CONTRACT_MAX_BYTES + 1024 * 1024
        if limit is None:
            await self.app(scope, receive, send)
            return
        headers = {k.lower(): v for k, v in scope.get('headers', [])}
        raw_length = headers.get(b'content-length')
        if raw_length:
            try:
                if int(raw_length) > limit:
                    response = JSONResponse({'detail': 'Размер запроса превышает допустимый предел'}, status_code=413)
                    await response(scope, receive, send)
                    return
            except ValueError:
                response = JSONResponse({'detail': 'Некорректный Content-Length'}, status_code=400)
                await response(scope, receive, send)
                return
        messages = []
        total = 0
        while True:
            message = await receive()
            if message['type'] == 'http.disconnect':
                return
            if message['type'] != 'http.request':
                continue
            total += len(message.get('body', b''))
            if total > limit:
                response = JSONResponse({'detail': 'Размер запроса превышает допустимый предел'}, status_code=413)
                await response(scope, receive, send)
                return
            messages.append(message)
            if not message.get('more_body', False):
                break
        async def replay_receive():
            if messages:
                return messages.pop(0)
            return await receive()
        await self.app(scope, replay_receive, send)


class HealthBypassTrustedHostMiddleware:
    """Пропускает healthcheck-запросы от балансировщика мимо проверки заголовка Host."""
    def __init__(self, app, allowed_hosts):
        self.app = app
        self.trusted_host = TrustedHostMiddleware(app, allowed_hosts=allowed_hosts)

    async def __call__(self, scope, receive, send):
        if scope.get('type') == 'http' and scope.get('path') == '/api/health':
            await self.app(scope, receive, send)
            return
        await self.trusted_host(scope, receive, send)


app = FastAPI(title='Сервис бронирования мест в общежитиях', version='7.28.0',
    docs_url=None if APP_ENV == 'production' else '/docs',
    redoc_url=None if APP_ENV == 'production' else '/redoc',
    openapi_url=None if APP_ENV == 'production' else '/openapi.json')
app.add_middleware(UploadSizeLimitMiddleware)
if ALLOWED_HOSTS:
    app.add_middleware(HealthBypassTrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)

@app.exception_handler(RequestValidationError)
async def precise_request_validation_error(request: Request, exc: RequestValidationError):
    """Explain incorrect field instead of opaque HTTP 422 or an SQL exception."""
    if request.url.path == '/api/login' and isinstance(exc.body, dict):
        capture_login_attempt(request, exc.body.get('login'), exc.body.get('organization_id'))
    ru_fields = {
        'building_id':'общежитие', 'floor_id':'этаж', 'block_id':'блок',
        'room_number':'номер комнаты', 'capacity':'вместимость комнаты',
        'gender_policy':'ограничение по полу', 'category_id':'категория комфортности',
        'room_id':'комната', 'bed_id':'койко-место', 'bed_number':'номер койки',
        'quantity':'количество мест', 'status':'статус', 'name':'название',
        'check_in':'дата заезда', 'check_out':'дата выезда',
        'tariff_id':'тариф', 'amount':'стоимость', 'reason':'причина',
    }
    problems=[]
    for error in exc.errors()[:5]:
        loc=[str(part) for part in error.get('loc',()) if part not in ('body','query','path')]
        field=ru_fields.get(loc[-1],loc[-1]) if loc else 'запрос'
        kind=error.get('type','')
        if kind=='missing': explanation='обязательное поле не заполнено'
        elif kind in ('int_parsing','int_type','float_parsing','float_type'):
            explanation='должно содержать число'
        elif kind=='string_too_short': explanation='слишком короткое значение'
        elif kind=='string_too_long': explanation='слишком длинное значение'
        elif kind in ('greater_than_equal','greater_than'):
            explanation='значение меньше допустимого'
        elif kind in ('less_than_equal','less_than'):
            explanation='значение больше допустимого'
        elif kind in ('date_parsing','date_from_datetime_parsing'):
            explanation='укажите корректную дату в формате ГГГГ-ММ-ДД'
        else: explanation='проверьте формат и допустимое значение'
        problems.append(f'{field}: {explanation}')
    detail = 'Не удалось выполнить действие: ' + '; '.join(problems)
    request.state.failure_reason = detail
    return JSONResponse(status_code=422,content={'detail':detail})

@app.exception_handler(HTTPException)
async def audited_http_error(request: Request, exc: HTTPException):
    # The failure event is persisted by a separate transaction in middleware.
    request.state.failure_reason = str(exc.detail)[:400]
    return JSONResponse(status_code=exc.status_code, content={'detail': exc.detail}, headers=exc.headers)


app.add_middleware(CORSMiddleware, allow_origins=CORS_ORIGINS, allow_credentials=True,
                   allow_methods=['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
                   allow_headers=['Accept', 'Content-Type', 'X-CSRF-Token'])
app.mount('/media', StaticFiles(directory=MEDIA_DIR), name='media')


@app.middleware('http')
async def no_cache_personal_inventory(request: Request, call_next):
    """Availability depends on authenticated profile and booking dates.

    Clients and reverse proxies must not reuse a response across users.
    """
    response = await call_next(request)
    path = request.url.path
    if (path in ('/api/catalog','/api/catalog/facets') or path == '/api/quote' or path == '/api/admin/inventory' or
        path.startswith('/api/roommates/') or path.startswith('/api/admin/roommates') or path.startswith('/api/platform/roommates') or
        path.startswith('/api/floors/') or path.startswith('/api/rooms/') or
        (path.startswith('/api/buildings/') and path.endswith('/floor-availability'))):
        response.headers['Cache-Control'] = 'private, no-store'
        response.headers['Vary'] = 'Cookie'
    return response



# Application audit correlation. Never log request bodies, passwords, tokens or query strings.
audit_request_id = ContextVar('audit_request_id', default=None)


def capture_login_attempt(request: Request, login, organization_id):
    if isinstance(login, str):
        request.state.attempted_login = ''.join(ch for ch in login.strip() if ch.isprintable())[:150]
    request.state.attempted_organization_id = organization_id if isinstance(organization_id, int) and not isinstance(organization_id, bool) and 0 < organization_id < 2**63 else None
    request.state.audit_auth_context = 'login_attempt'


def audit_api_request(request: Request, status: int, reason: str, elapsed_ms: int = 0):
    if not request.url.path.startswith('/api/'):
        return
    import logging
    global engine
    event = 'HTTP_REQUEST_FAILED' if status >= 400 else 'HTTP_API_ACTION'
    result = 'ERROR' if status >= 400 else 'SUCCESS'
    if result == 'SUCCESS' and getattr(request.state, 'support_org_id', None):
        event = 'PLATFORM_SUPPORT_API_ACTION'
    actor = getattr(request.state, 'audit_actor', None) or {}
    details = {
        'request_id': getattr(request.state, 'audit_request_id', None),
        'method': request.method, 'path': request.url.path[:180],
        'route': getattr(request.scope.get('route'), 'path', None),
        'status_code': status, 'duration_ms': elapsed_ms,
        'auth_context': getattr(request.state, 'audit_auth_context', 'anonymous'),
    }
    if actor.get('login'):
        details['actor_login'] = actor['login']
    if actor.get('role'):
        details['actor_role'] = actor['role']
    if getattr(request.state, 'attempted_login', None):
        details['attempted_login'] = request.state.attempted_login
        details['attempted_organization_id'] = request.state.attempted_organization_id
    if getattr(request.state, 'support_org_id', None):
        details['platform_support'] = True
        details['actor_role'] = 'PLATFORM_ADMIN'
    db_error = getattr(request.state, 'db_error', None) or {}
    details.update({k: db_error[k] for k in ('stage','sqlstate','constraint','column') if k in db_error})
    # Independent transaction: a rollback of the action must not erase the error.
    try:
        if engine is None:
            engine = create_engine(DATABASE_URL, pool_pre_ping=True, future=True)
        with engine.begin() as connection:
            actor_id = actor.get('id')
            org_id = getattr(request.state, 'support_org_id', None) or actor.get('organization_id')
            # Logout can be completed without a database round trip in the handler.
            if actor_id is None and getattr(request.state, 'logout_actor_id', None):
                identity = connection.execute(text('SELECT id,login,role,organization_id FROM dorm_booking.users WHERE id=:id'), {'id':request.state.logout_actor_id}).mappings().first()
                if identity:
                    actor_id = identity['id']; org_id = identity['organization_id']
                    details.update(actor_login=identity['login'],actor_role=identity['role'])
            if actor_id is not None:
                identity = connection.execute(text('SELECT id FROM dorm_booking.users WHERE id=:id'), {'id':actor_id}).first()
                if not identity: actor_id = None
            # Attempted organization is a claim, not proof of authenticated identity.
            if org_id is None:
                org_id = details.get('attempted_organization_id')
            if org_id is not None and not connection.execute(text('SELECT id FROM dorm_booking.organizations WHERE id=:id'), {'id':org_id}).first():
                org_id = None
            connection.execute(text('''INSERT INTO dorm_booking.activity_logs
                (organization_id,actor_user_id,event_type,entity_type,result,message,details)
                VALUES (:org,:actor,:event,'api_request',:result,:reason,CAST(:details AS jsonb))'''),
                {'org':org_id,'actor':actor_id,'event':event,'result':result,
                 'reason':str(reason or 'Действие API')[:400],
                 'details':json.dumps(details,ensure_ascii=False)})
    except Exception as exc:
        # Keep a structured fallback in the service log, without SQL parameters or secrets.
        logging.getLogger('dorm_booking.audit').error('audit_write_failed event=%s result=%s context=%s cause=%s',
            event,result,json.dumps(details,ensure_ascii=False),type(exc).__name__)


def audit_failed_api_request(request: Request, status: int, reason: str):
    audit_api_request(request, status, reason)


def csrf_failure_reason(request: Request) -> Optional[str]:
    """Require same-origin requests and a signed double-submit token for cookie-authenticated writes."""
    if not request.url.path.startswith('/api/') or request.method.upper() in ('GET', 'HEAD', 'OPTIONS', 'TRACE'):
        return None
    origin = request.headers.get('origin')
    if origin:
        host = request.headers.get('host', '').lower()
        try:
            parsed = urlsplit(origin)
            same_host = parsed.scheme in ('http', 'https') and parsed.netloc.lower() == host
        except ValueError:
            same_host = False
        if origin not in CORS_ORIGINS and not same_host:
            return 'Источник запроса не разрешён'
    elif request.headers.get('sec-fetch-site', '').lower() == 'cross-site':
        return 'Межсайтовый запрос запрещён'
    if request.url.path in ('/api/login', '/api/logout'):
        return None
    signed_cookie = request.cookies.get(COOKIE)
    if not signed_cookie:
        return None  # Public request; endpoint validation and origin checks still apply.
    try:
        identity = serializer.loads(signed_cookie, max_age=SESSION_TTL)
    except (BadSignature, SignatureExpired):
        return None  # Protected endpoints reject the invalid session in current_user.
    expected = identity.get('csrf_token') if isinstance(identity, dict) else None
    cookie_token = request.cookies.get(CSRF_COOKIE)
    header_token = request.headers.get('x-csrf-token')
    if not (isinstance(expected, str) and isinstance(cookie_token, str) and isinstance(header_token, str)
            and expected and hmac.compare_digest(expected, cookie_token)
            and hmac.compare_digest(cookie_token, header_token)):
        return 'Не пройдена проверка CSRF. Обновите страницу и повторите действие.'
    return None


# Polling and health checks are not user actions. Ordinary GET reads stay in access logs;
# downloads and recommendation generation may have side effects or expose data.
def should_audit_success(request: Request):
    path = request.url.path
    if not path.startswith('/api/') or path in ('/api/catalog','/api/catalog/facets','/api/forecast','/api/quote',
            '/api/internal/onec/system-events/pull'):
        return False
    if request.method in ('POST','PUT','PATCH','DELETE'):
        return True
    if request.method != 'GET':
        return False
    if path.startswith('/api/admin/exports/') or path.endswith('/contract'):
        return True
    return bool(AUDIT_LOG_READS and getattr(request.state,'audit_actor',None)
        and path not in ('/api/health','/api/me','/api/session','/api/workspace/pending-counts',
                         '/api/platform/logs','/api/platform/gpb/diagnostics','/api/admin/logs','/api/admin/partners'))


@app.middleware('http')
async def audit_failed_requests(request: Request, call_next):
    request.state.audit_request_id = secrets.token_hex(16)
    token = audit_request_id.set(request.state.audit_request_id)
    started = perf_counter()
    try:
        try:
            csrf_error = csrf_failure_reason(request)
            if csrf_error:
                request.state.failure_reason = csrf_error
                response = JSONResponse(status_code=403, content={'detail': csrf_error})
            else:
                response = await call_next(request)
        except Exception as exc:
            await run_in_threadpool(audit_api_request, request, 500, 'Внутренняя ошибка сервера (' + type(exc).__name__ + ')', int((perf_counter()-started)*1000))
            raise
        if response.status_code >= 400:
            reason = getattr(request.state, 'failure_reason', '') or ('Ошибка HTTP ' + str(response.status_code))
            await run_in_threadpool(audit_api_request, request, response.status_code, reason, int((perf_counter()-started)*1000))
        elif should_audit_success(request):
            await run_in_threadpool(audit_api_request, request, response.status_code, 'Действие API выполнено', int((perf_counter()-started)*1000))
        response.headers['X-Request-ID'] = request.state.audit_request_id
        response.headers.setdefault('X-Content-Type-Options', 'nosniff')
        response.headers.setdefault('X-Frame-Options', 'DENY')
        response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
        response.headers.setdefault('Permissions-Policy', 'camera=(), microphone=()')
        if request.url.path.startswith('/api/'):
            response.headers.setdefault('Cache-Control', 'private, no-store')
        if APP_ENV == 'production' and COOKIE_SECURE:
            response.headers.setdefault('Strict-Transport-Security', 'max-age=31536000')
        return response
    finally:
        audit_request_id.reset(token)


class JavaScriptStaticFiles(StaticFiles):
    """MIME fix for Windows when serving the React production build."""
    async def get_response(self, path, scope):
        response = await super().get_response(path, scope)
        if path.lower().endswith(('.js', '.mjs')):
            response.headers['content-type'] = 'text/javascript; charset=utf-8'
        return response


if (FRONTEND_DIST / 'assets').is_dir():
    app.mount('/assets', JavaScriptStaticFiles(directory=FRONTEND_DIST / 'assets'), name='react-assets')


def db_session(request: Request):
    global engine
    if engine is None:
        engine = create_engine(DATABASE_URL, pool_pre_ping=True, future=True)
    with Session(engine) as session:
        yield session


def rows(db: Session, query: str, **params: Any) -> list[dict]:
    return [dict(row) for row in db.execute(text(query), params).mappings().all()]


def row(db: Session, query: str, **params: Any) -> Optional[dict]:
    result = db.execute(text(query), params).mappings().first()
    return dict(result) if result else None


def scalar(db: Session, query: str, **params: Any):
    return db.execute(text(query), params).scalar_one_or_none()


def json_data(value):
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    raise TypeError(type(value).__name__)


def fail(message: str, status: int = 400):
    raise HTTPException(status_code=status, detail=message)


def wrap_db_error(exc):
    message = str(getattr(exc, 'orig', exc)).split('\n')[0]
    if isinstance(exc, IntegrityError):
        # Diagnose the actual database constraint instead of only reporting a
        # generic insertion failure. Never remove/disable financial checks.
        diagnostic = getattr(getattr(exc, 'orig', None), 'diag', None)
        constraint_name = getattr(diagnostic, 'constraint_name', None)
        if constraint_name == 'uq_organizations_inn_normalized':
            return HTTPException(409, 'Организация с таким ИНН уже зарегистрирована. Проверьте реестр организаций.')
        sqlstate = getattr(getattr(exc, 'orig', None), 'pgcode', None) or getattr(getattr(exc, 'orig', None), 'sqlstate', None)
        if constraint_name == 'gpb_checkout_bed_conflict':
            return HTTPException(409, 'Койко-место временно забронировано: ожидается завершение оплаты.')
        if constraint_name == 'gpb_checkout_quota_conflict':
            return HTTPException(409, 'На выбранные даты в пуле нет свободных мест или часть мест ожидает завершения оплаты.')
        if constraint_name in ('ex_period_no_overlap', 'ex_quota_slot_no_overlap') or (
            sqlstate == '23P01' and ('ex_period_no_overlap' in message or 'ex_quota_slot_no_overlap' in message)
        ):
            if constraint_name == 'ex_quota_slot_no_overlap' or 'ex_quota_slot_no_overlap' in message:
                return HTTPException(409, 'На выбранные даты все места этого пула уже забронированы. Выберите другой период или вариант проживания.')
            return HTTPException(409, 'Это койко-место уже забронировано на выбранные даты. Выберите другое место или период проживания.')
        if constraint_name == 'ck_booking_fee_snapshot' or 'ck_booking_fee_snapshot' in message:
            return HTTPException(409,
                'Сумма комиссии не совпадает с её снимком в PostgreSQL. '
                'Проверьте, выполнена ли миграция '
                'backend/migrations/2026_11_12_v6_9_repair_booking_fee_snapshot.sql '
                'после v6.7. Если миграция уже выполнена, проверьте '
                'fee_base_amount_snapshot и формулу комиссии.')
        # CSV imports with explicit PKs do not advance IDENTITY/SERIAL sequences.
        constraint = str(getattr(getattr(exc, 'orig', None), 'diag', None) or '')
        if (
            ('нарушает ограничение уникальности' in message and '_pkey' in message)
            or ('duplicate key value' in message.lower() and '_pkey' in (message + constraint))
        ):
            return HTTPException(409,
                "Конфликт первичного ключа PostgreSQL. После импорта CSV проверьте "
                "последовательности ID (SQL-скрипт 01_синхронизация_ID_всех_таблиц.sql).")
        # Frequent conflicts from administrator forms: return field-level errors.
        constraint_messages = {
            'uq_room_in_block':'Комната с таким номером уже существует в выбранном блоке. Укажите другой номер.',
            'uq_room_without_block':'Комната с таким номером уже существует на выбранном этаже. Укажите другой номер.',
            'uq_bed_room_number':'Место с таким номером уже существует в этой комнате.',
            'uq_floor_building_number':'Этаж с таким номером уже существует в выбранном общежитии.',
            'uq_block_building_code':'Блок с таким кодом уже существует в этом общежитии.',
            'ex_period_no_overlap':'Койка уже занята на выбранные даты. Выберите другое место или период.',
            'ex_quota_slot_no_overlap':'Этот слот количественного пула уже забронирован на выбранные даты.',
            'ck_room_active_category':'Для активной комнаты требуется указать категорию комфортности.',
            'ck_users_settlement_period':'Некорректный период поселения. Проверьте даты и применение миграции v8.24.',
            'uq_booking_active_student_login':'У этого логина уже есть действующая бронь без заселения. Сначала отмените её или заселитесь.',
            'uq_student_ticket_per_org':'Студенческий билет с таким номером уже зарегистрирован в организации.',
            'uq_selected_student_card_per_login':'Для логина уже выбран другой студенческий билет. Обновите страницу и повторите выбор.',
            'uq_nonstudent_login_per_org':'Логин уже используется другой учётной записью.',
        }
        if constraint_name in constraint_messages:
            return HTTPException(409, constraint_messages[constraint_name])
        if sqlstate == '23505':
            return HTTPException(409, 'Такая запись уже существует. Проверьте номер или название и выберите уникальное значение.')
        if sqlstate == '23503':
            return HTTPException(409, 'Запись связана с другими объектами. Сначала удалите или измените зависимые записи.')
        if sqlstate == '23514':
            return HTTPException(409, 'Не выполнено ограничение данных: проверьте статус, вместимость, пол и обязательные параметры.')
        return HTTPException(409, 'Операция конфликтует с существующими данными. Проверьте уникальность номера и связанные объекты.')
    # Expected business-rule exceptions from PostgreSQL must be clear to the person.
    business_errors = (
        ('GPB_CANCEL_WINDOW_CLOSED','Отмена недоступна после предполагаемого прибытия, заселения или закрытия заявки.'),
        ('GPB_CANCEL_CONDITIONS_CHANGED','Условия отмены изменились. Обновите страницу и подтвердите отмену повторно.'),
        ('GPB_ARRIVAL_PAYMENT_NOT_CONFIRMED','Невозможно заселить: платёж не подтверждён или отменяется.'),
        ('Новое правило этажа конфликтует', 'Ограничение по полу этажа противоречит характеристикам здания или комнат.'),
        ('Конфликт распределения по полу', 'Ограничения по полу здания, этажа, блока и комнаты несовместимы. Исправьте их перед сохранением.'),
        ('Конфликт правил размещения по полу', 'Ограничение по полу противоречит параметрам вышестоящего уровня.'),
        ('Пол пользователя несовместим', 'Это место не подходит для вашего пола. Выберите другое место.'),
        ('Несовместим пол размещения', 'Это место не подходит для вашего пола. Выберите другое место.'),
        ('У пользователя есть пересекающееся бронирование', 'У вас уже есть бронирование на эти даты.'),
        ('Строки одного студенческого логина должны иметь одинаковые', 'Проверьте, что у всех билетов одного логина совпадают ФИО, пол, гражданство и пароль.'),
        ('Для дополнительного студенческого билета укажите его номер', 'Для дополнительной строки этого логина укажите уникальный номер студенческого билета.'),
        ('Логин уже используется другой учётной записью', 'Этот логин уже используется другой учётной записью.'),
        ('Логин уже используется не студенческой учётной записью', 'Этот логин уже используется не студенческой учётной записью.'),
        ('Все записи этого логина заблокированы', 'Все студенческие билеты этого логина заблокированы. Сначала разблокируйте студента.'),
        ('Это койко-место уже забронировано', 'Это койко-место уже забронировано на выбранные даты. Выберите другое место или период проживания.'),
        ('Нет подходящего тарифа', 'На выбранные даты для вашей категории нет подходящего тарифа.'),
        ('Нет тарифа проживания', 'Для этого места не настроен подходящий тариф.'),
        ('Для этого койко-места не назначен подходящий активный тариф', 'Это место сейчас недоступно: для вашей категории и даты не назначен подходящий активный тариф.'),
        ('Выбранный тариф не соответствует общежитию', 'Выбранный тариф не соответствует характеристикам места.'),
        ('Место не опубликовано', 'Место больше недоступно для бронирования.'),
        ('Пол койки противоречит', 'Ограничение по полу противоречит характеристикам общежития или комнаты.'),
        ('Заезд возможен через', 'Выбранная дата заезда не соответствует правилам организации.'),
        ('Койка не соответствует пулу', 'Выбранное место не соответствует общежитию, комфортности, вместимости или статусу физического пула.'),
        ('Неактивное здание/комната/этаж/блок', 'Невозможно назначить место: его общежитие, этаж, блок или комната не активны.'),
        ('Резерв количественного слота не активен', 'Нельзя назначить койку: резерв в количественном пуле уже отменён или завершён.'),
        ('Это не нераспределённый QUOTA-резерв', 'Назначение невозможно: заявка отменена, завершена или место уже назначено.'),
        ('Назначенная койка не принадлежит количественному пулу', 'Эта койка не закреплена за выбранным физическим пулом.'),
        ('Назначенная койка имеет другой период/организацию', 'Даты или организация выбранной койки не совпадают с заявкой.'),
        ('Место закреплено за активным пулом', 'Место уже зарезервировано для количественного пула.'),
        ('Нельзя выключить пул с действующими', 'В пуле остались текущие или будущие бронирования. Сначала урегулируйте их.'),
        ('Менять состав можно только', 'Состав активированного пула нельзя менять напрямую. Используйте безопасное исключение коек.'),
        ('Койка закреплена за количественным пулом', 'Сначала исключите койку из количественного пула, затем опубликуйте её отдельно.'),
        ('нет подходящего', 'Не найдены подходящие параметры для этого действия. Проверьте тариф, доступность и статус места.'),
    )
    for needle, friendly in business_errors:
        if needle.casefold() in message.casefold():
            return HTTPException(409, friendly)
    # PostgreSQL's explicit RAISE EXCEPTION uses SQLSTATE P0001. It contains a
    # business explanation, not SQL syntax. Return a sanitized version rather
    # than a generic phrase. Internal DDL/constraint errors remain server-side.
    origin = getattr(exc, 'orig', exc)
    state = getattr(origin, 'pgcode', None) or getattr(origin, 'sqlstate', None)
    if state == 'P0001':
        import re
        detail = re.sub(r'(?i)^(?:ERROR|ОШИБКА)\s*:\s*', '', message).strip()
        # Never leak SQL identifiers, source snippets, or untrusted huge text.
        if (0 < len(detail) <= 250 and not any(tok in detail.lower() for tok in
            ('select ', 'update ', 'insert ', 'delete ', 'constraint ', 'sqlstate', 'pg_', 'dorm_booking.'))):
            return HTTPException(409, detail)
    if state == '23503':
        return HTTPException(409, 'Объект связан с другими данными и не может быть изменён или удалён до удаления этих связей.')
    if state == '23505':
        return HTTPException(409, 'Запись с такими параметрами уже существует. Проверьте номер комнаты, места или название.')
    if state == '23514':
        return HTTPException(409, 'Значения не соответствуют ограничениям данных. Проверьте пол, статус, вместимость и связанные объекты.')
    return HTTPException(400, 'Операция отклонена базой данных. Уточните параметры и обратитесь к администратору, указав время операции.')



def organization_creation_db_error(exc: SQLAlchemyError, stage: str) -> HTTPException:
    """Explain a failed creation without exposing SQL or connection details.

    PostgreSQL SQLSTATE is stable; localized text and SQLAlchemy exception
    formatting are not. Unknown failures carry a reference for server-side logs.
    """
    source = getattr(exc, 'orig', exc)
    diag = getattr(source, 'diag', None)
    state = getattr(source, 'sqlstate', None) or getattr(source, 'pgcode', None)
    constraint = getattr(diag, 'constraint_name', None)
    column = getattr(diag, 'column_name', None)
    if constraint == 'uq_organizations_inn_normalized':
        return HTTPException(409, 'Организация с таким ИНН уже зарегистрирована. Проверьте реестр организаций.')
    if constraint == 'organizations_pkey':
        return HTTPException(409,
            'Не удалось создать организацию: счётчик идентификаторов организаций '
            'не соответствует существующим записям. Администратору БД необходимо '
            'проверить последовательность organizations.id после импорта.')
    field_checks = {
        'organizations_inn_check': 'ИНН должен содержать 10 или 12 цифр.',
        'organizations_kpp_check': 'КПП должен содержать 9 цифр.',
        'organizations_ogrn_check': 'ОГРН должен содержать 13 или 15 цифр.',
        'organizations_organization_type_check': 'Выбран недопустимый тип организации.',
        'organizations_status_check': 'Выбран недопустимый статус организации.',
    }
    if constraint in field_checks:
        return HTTPException(422, 'Не удалось создать организацию: ' + field_checks[constraint])
    columns = {
        'name': 'полное наименование', 'short_name': 'краткое наименование',
        'organization_type': 'тип организации', 'inn': 'ИНН', 'city': 'город',
        'id': 'идентификатор организации',
    }
    if state == '23502':
        field = columns.get(column, 'одно из обязательных полей')
        return HTTPException(422, f'Не удалось создать организацию: не заполнено поле «{field}».')
    if state == '23505':
        return HTTPException(409,
            'Не удалось создать организацию: в базе уже есть запись с такими уникальными данными. '
            'Проверьте ИНН и реестр организаций.')
    if state == '22001':
        return HTTPException(422, 'Не удалось создать организацию: одно из текстовых полей превышает допустимую длину.')
    if state == '23503':
        return HTTPException(409,
            'Не удалось создать организацию: нарушена связь с другой записью базы данных '
            f'на этапе «{stage}».')
    if state in ('42P08', '42P18'):
        return HTTPException(503,
            'Не удалось создать организацию: PostgreSQL не смог определить тип параметра '
            f'на этапе «{stage}» (код {state}). Обновите backend до версии v6.24.')
    if state == '42501':
        return HTTPException(503, 'Не удалось создать организацию: у подключения PostgreSQL недостаточно прав на запись.')
    if state in ('42P01', '42703', '42883', '42704'):
        return HTTPException(503,
            'Не удалось создать организацию: структура PostgreSQL не соответствует установленной '
            f'версии приложения (код {state}, этап «{stage}»). Проверьте применённые миграции.')
    if state == '23514':
        return HTTPException(422,
            'Не удалось создать организацию: значение одного из полей нарушает ограничение БД. '
            'Проверьте реквизиты, название и тип организации.')
    if state == 'P0001':
        # Business rules may raise this state without a named constraint.
        primary = (getattr(diag, 'message_primary', '') or '').strip()
        if primary and len(primary) <= 240 and not any(part in primary.lower() for part in
            ('select ', 'insert ', 'update ', 'delete ', 'dorm_booking.', 'sqlstate', 'constraint ')):
            return HTTPException(409, primary)
    import secrets
    ref = secrets.token_hex(4).upper()
    import logging
    logging.getLogger('dorm_booking.organizations').error(
        'Organization creation failed ref=%s stage=%s sqlstate=%s constraint=%s column=%s cause=%s',
        ref, stage, state, constraint, column,
        str(getattr(diag, 'message_primary', '') or type(exc).__name__)[:300])
    return HTTPException(500,
        f'Не удалось создать организацию на этапе «{stage}». '
        f'Код PostgreSQL: {state or "не определён"}. Номер ошибки: {ref}. '
        'Передайте эти данные администратору для поиска причины в журнале сервера.')

def log(db: Session, actor: Optional[dict], event: str, entity: Optional[str] = None,
        entity_id: Optional[int] = None, message: str = '', details: Optional[dict] = None,
        org_id: Optional[int] = None):
    payload=dict(details or {})
    if audit_request_id.get(): payload['request_id'] = audit_request_id.get()
    if (actor or {}).get('login'): payload['actor_login'] = actor['login']
    if (actor or {}).get('platform_support_mode'):
        payload.update(platform_support=True, platform_actor_id=actor['id'])
    db.execute(text("""
        INSERT INTO dorm_booking.activity_logs
        (organization_id, actor_user_id, event_type, entity_type, entity_id, result, message, details)
        VALUES (:org, :actor, :evt, :entity, :id, 'SUCCESS', :message, CAST(:details AS jsonb))
    """), dict(org=org_id if org_id is not None else (actor or {}).get('organization_id'),
                actor=(actor or {}).get('id'), evt=event, entity=entity, id=entity_id,
                message=message, details=json.dumps(payload, ensure_ascii=False)))


def make_hash(password: str) -> str:
    """scrypt (stdlib); never persist Excel plaintext passwords."""
    salt = secrets.token_bytes(16)
    key = hashlib.scrypt(password.encode('utf-8'), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return 'scrypt$16384$8$1$' + base64.b64encode(salt).decode() + '$' + base64.b64encode(key).decode()


def split_full_name(full_name: str):
    parts=(full_name or '').strip().split()
    if len(parts)<2:
        fail('Укажите фамилию и имя раздельно, через пробел')
    return parts[0],parts[1],(' '.join(parts[2:]) if len(parts)>2 else None)


def verify_hash(password: str, password_hash: Optional[str]) -> bool:
    if not password_hash:
        return False
    try:
        alg, n, r, p, salt, digest = password_hash.split('$')
        if alg != 'scrypt':
            return False
        actual = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt),
                                n=int(n), r=int(r), p=int(p), dklen=32)
        return secrets.compare_digest(actual, base64.b64decode(digest))
    except (ValueError, TypeError):
        return False


DUMMY_PASSWORD_HASH = make_hash(secrets.token_urlsafe(32))


def privacy_hash(value: str, purpose: str) -> str:
    return hmac.new(SECRET_KEY.encode('utf-8'), (purpose + ':' + value).encode('utf-8'), hashlib.sha256).hexdigest()


def session_token_hash(session_id: str) -> str:
    return hashlib.sha256(session_id.encode('utf-8')).hexdigest()


def login_rate_keys(request: Request, login: str):
    client_ip = request.client.host if request.client and request.client.host else 'unknown'
    normalized_login = (login or '').strip().casefold()[:160]
    return privacy_hash(client_ip, 'login-ip'), privacy_hash(normalized_login, 'login-name')


def check_login_rate_limit(db: Session, ip_hash: str, login_hash: str):
    # Serialize checks for the same source and credential pair so parallel
    # requests cannot all pass the threshold before failures are inserted.
    db.execute(text('SELECT pg_advisory_xact_lock(hashtext(:ip), 0)'), {'ip':ip_hash})
    db.execute(text('SELECT pg_advisory_xact_lock(hashtext(:ip), hashtext(:login))'),
               {'ip':ip_hash,'login':login_hash})
    pair_count = int(scalar(db, '''SELECT count(*) FROM dorm_booking.auth_login_failures
        WHERE ip_hash=:ip AND login_hash=:login AND attempted_at>now()-interval '15 minutes' ''',
        ip=ip_hash, login=login_hash) or 0)
    ip_count = int(scalar(db, '''SELECT count(*) FROM dorm_booking.auth_login_failures
        WHERE ip_hash=:ip AND attempted_at>now()-interval '15 minutes' ''', ip=ip_hash) or 0)
    if pair_count >= 10 or ip_count >= 100:
        raise HTTPException(status_code=429, detail='Слишком много неудачных попыток входа. Повторите через 15 минут.',
                            headers={'Retry-After': '900'})


def record_login_failure(db: Session, ip_hash: str, login_hash: str):
    db.execute(text('INSERT INTO dorm_booking.auth_login_failures(ip_hash,login_hash) VALUES(:ip,:login)'),
               {'ip': ip_hash, 'login': login_hash})
    db.execute(text("DELETE FROM dorm_booking.auth_login_failures WHERE attempted_at < now()-interval '24 hours'"))
    db.commit()


def enforce_public_rate_limit(db: Session, request: Request, route_key: str, limit: int, window_seconds: int):
    client_ip = request.client.host if request.client and request.client.host else 'unknown'
    ip_hash = privacy_hash(client_ip, 'public-api-ip')
    db.execute(text('SELECT pg_advisory_xact_lock(hashtext(:ip), hashtext(:route))'),
               {'ip':ip_hash,'route':route_key})
    count = int(scalar(db, '''SELECT count(*) FROM dorm_booking.public_api_rate_limits
        WHERE route_key=:route AND ip_hash=:ip AND created_at>now()-(CAST(:window AS integer) * interval '1 second')''',
        route=route_key,ip=ip_hash,window=window_seconds) or 0)
    if count >= limit:
        retry = max(1, int(window_seconds))
        raise HTTPException(status_code=429, detail='Слишком много запросов. Повторите позже.',
                            headers={'Retry-After':str(retry)})
    db.execute(text('INSERT INTO dorm_booking.public_api_rate_limits(route_key,ip_hash) VALUES(:route,:ip)'),
               {'route':route_key,'ip':ip_hash})
    db.execute(text("DELETE FROM dorm_booking.public_api_rate_limits WHERE created_at<now()-interval '7 days'"))
    db.commit()


def set_auth_cookies(response: Response, user: dict, session_id: str, csrf_token: str,
                     *, support_token: Optional[str] = None, max_age: Optional[int] = None):
    payload = {'id': user['id'],
        'password_stamp': hashlib.sha256((user.get('password_hash') or '').encode()).hexdigest()[:24],
        'session_id': session_id, 'csrf_token': csrf_token}
    if support_token:
        payload['platform_support_token'] = support_token
    ttl = SESSION_TTL if max_age is None else max_age
    response.set_cookie(COOKIE, serializer.dumps(payload), httponly=True, secure=COOKIE_SECURE,
                        samesite=COOKIE_SAMESITE, max_age=ttl, path='/')
    response.set_cookie(CSRF_COOKIE, csrf_token, httponly=False, secure=COOKIE_SECURE,
                        samesite=COOKIE_SAMESITE, max_age=ttl, path='/')


def current_user(request: Request, db: Session = Depends(db_session)) -> dict:
    token = request.cookies.get(COOKIE)
    if not token:
        request.state.audit_auth_context = 'no_session'
        fail('Требуется вход в систему', 401)
    try:
        identity = serializer.loads(token, max_age=SESSION_TTL)
    except (BadSignature, SignatureExpired):
        request.state.audit_auth_context = 'invalid_or_expired_session'
        fail('Сессия недействительна или истекла', 401)
    if not isinstance(identity, dict) or not identity.get('session_id') or not identity.get('csrf_token'):
        request.state.audit_auth_context = 'legacy_or_invalid_session'
        fail('Сессия устарела. Войдите снова.', 401)
    try:
        user_id = int(identity['id'])
    except (KeyError, TypeError, ValueError):
        fail('Сессия недействительна', 401)
    active_session = scalar(db, '''SELECT 1 FROM dorm_booking.auth_sessions
        WHERE user_id=:id AND session_hash=:hash AND revoked_at IS NULL AND expires_at>now()''',
        id=user_id, hash=session_token_hash(identity['session_id']))
    if not active_session:
        request.state.audit_auth_context = 'revoked_or_missing_session'
        fail('Сессия завершена. Войдите снова.', 401)
    request.state.auth_identity = identity
    u = row(db, 'SELECT * FROM dorm_booking.users WHERE id=:id', id=user_id)
    if u:
        request.state.audit_actor = {k:u.get(k) for k in ('id','login','role','organization_id')}
        request.state.audit_auth_context = 'signed_session'
    if u and u.get('deleted_at'):
        fail('Доступ к удалённой учётной записи отключён', 401)
    if u and u['status'] == 'BLOCKED':
        fail('Данный аккаунт заблокирован', 401)
    if not u or u['status'] != 'ACTIVE':
        fail('Доступ к аккаунту отключён', 401)
    if identity.get('password_stamp') != hashlib.sha256((u.get('password_hash') or '').encode()).hexdigest()[:24]:
        fail('Сессия устарела. Войдите снова', 401)
    if u['organization_id']:
        org = row(db, 'SELECT * FROM dorm_booking.organizations WHERE id=:id', id=u['organization_id'])
        # Disabled organizations cannot be administered using their regular
        # accounts/sessions. Only the audited platform support session below
        # can access them while status=INACTIVE.
        if not org or org['platform_blocked_at'] or org['status'] != 'ACTIVE':
            fail('Организация недоступна: доступ временно отключён', 403)
        u['organization_type']=org['organization_type']
    support_token = identity.get('platform_support_token')
    if support_token:
        # A platform administrator temporarily acquires organization-scoped
        # permissions ONLY for a disabled organization. Identity stays real.
        if u['role'] != 'PLATFORM_ADMIN' or u['organization_id'] is not None:
            fail('Недопустимая сессия сопровождения', 403)
        token_hash=hashlib.sha256(str(support_token).encode('utf-8')).hexdigest()
        support=row(db, '''SELECT s.organization_id,s.target_organization_id,s.actor_user_id,
                                  s.reason,o.status AS organization_status,o.name AS organization_name,
                                  o.short_name AS organization_short_name,o.organization_type
            FROM dorm_booking.platform_support_sessions s
            JOIN dorm_booking.organizations o ON o.id=s.organization_id
            WHERE s.token_hash=:token_hash AND s.actor_user_id=:actor
              AND s.ended_at IS NULL AND s.expires_at>now()''',
            token_hash=token_hash,actor=u['id'])
        if not support or support['organization_status']!='INACTIVE':
            fail('Сессия сопровождения завершена или организация активна. Вернитесь в кабинет платформы.',403)
        request.state.support_org_id=support['organization_id']
        request.state.support_actor_id=u['id']
        u={**u,'role':'ORG_ADMIN','organization_id':support['organization_id'],
           'platform_support_mode':True,'platform_actor_id':u['id'],
           'organization_name':support['organization_name'],
           'organization_short_name':support['organization_short_name'],
           'organization_type':support.get('organization_type')}
    request.state.audit_auth_context = 'authenticated'
    return u


def roles(user: dict, *permitted: str):
    if user['role'] not in permitted:
        fail('Недостаточно прав', 403)


def own_org(user: dict, organization_id: int):
    roles(user, 'ORG_ADMIN')
    if user['organization_id'] != organization_id:
        fail('Операция с чужой организацией запрещена', 403)


def clock_date(db: Session):
    """The transaction's effective date, consistent with PostgreSQL booking checks."""
    return scalar(db, "SELECT (now() AT TIME ZONE 'Europe/Moscow')::date")


def local_date(org_tz=None):
    if org_tz is None:
        org_tz = require_env('DEFAULT_TIMEZONE')
    try:
        return datetime.now(ZoneInfo(org_tz)).date()
    except Exception:
        return date.today()


class LoginInput(BaseModel):
    login: str = Field(min_length=1, max_length=160)
    password: str = Field(min_length=1, max_length=256)
    organization_id: Optional[int] = Field(default=None, gt=0)


# Counts of unresolved work, not per-user read receipts. One SQL statement per role.
@app.get('/api/workspace/pending-counts')
def workspace_pending_counts(db: Session = Depends(db_session), u: dict = Depends(current_user)):
    roles(u, 'PLATFORM_ADMIN', 'ORG_ADMIN')
    if u['role'] == 'PLATFORM_ADMIN':
        return row(db, """SELECT
          (SELECT count(*) FROM dorm_booking.partner_applications WHERE status IN ('NEW','IN_REVIEW')) AS partner_applications,
          (SELECT count(*) FROM dorm_booking.partner_invitations m JOIN dorm_booking.partner_applications pa ON pa.id=m.application_id
           JOIN dorm_booking.organizations o ON o.id=m.university_id JOIN dorm_booking.organizations h ON h.id=pa.host_organization_id
           WHERE m.status='REQUESTED' AND pa.status='APPROVED' AND o.status='ACTIVE' AND o.platform_blocked_at IS NULL
             AND h.status='ACTIVE' AND h.platform_blocked_at IS NULL) AS partners,
          (SELECT count(*) FROM dorm_booking.amenity_change_requests WHERE status='PENDING') AS amenities,
          (SELECT count(*) FROM dorm_booking.reference_change_requests WHERE status='PENDING' AND request_type='ADD') AS "references",
          (SELECT count(*) FROM dorm_booking.roommate_profiles p JOIN dorm_booking.users usr
             ON usr.id=p.user_id AND usr.organization_id=p.organization_id
             WHERE p.status='PENDING' AND usr.role='STUDENT' AND usr.status='ACTIVE' AND usr.deleted_at IS NULL) AS roommates
        """)
    oid = org_admin(u)
    return row(db, """SELECT
       (SELECT count(DISTINCT (bundle_id IS NOT NULL, COALESCE(bundle_id,id))) FROM dorm_booking.bookings WHERE management_organization_id=:org AND status='PENDING_ADMIN') AS bookings,
       (SELECT count(*) FROM dorm_booking.guest_accesses WHERE host_organization_id=:org AND status='WAITING_ADMIN') AS guest_approvals,
       (SELECT count(*) FROM dorm_booking.partner_invitations m
          JOIN dorm_booking.partner_applications pa ON pa.id=m.application_id
          JOIN dorm_booking.organizations o ON o.id=m.university_id
          JOIN dorm_booking.organizations h ON h.id=pa.host_organization_id
          WHERE m.university_id=:org AND m.status='PENDING' AND pa.status='APPROVED' AND pa.host_removed_at IS NULL
          AND o.organization_type='UNIVERSITY' AND o.status='ACTIVE' AND o.platform_blocked_at IS NULL
          AND h.organization_type='APARTMENT_OPERATOR' AND h.status='ACTIVE' AND h.platform_blocked_at IS NULL)
       + (SELECT count(*) FROM dorm_booking.platform_messages pm
          WHERE pm.recipient_organization_id=:org AND pm.read_at IS NULL) AS messages
    """, org=oid)


@app.get('/api/health')
def health(db: Session = Depends(db_session)):
    """Real DB health; no fake healthy response when PostgreSQL is offline."""
    try:
        version = scalar(db, """SELECT CASE WHEN EXISTS (
          SELECT 1 FROM information_schema.columns WHERE table_schema='dorm_booking'
          AND table_name='tariffs' AND column_name='billing_unit')
          AND EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='dorm_booking'
          AND table_name='users' AND column_name='citizenship_category')
          THEN 'v2.0' ELSE 'unsupported' END""")
        if version != 'v2.0':
            fail('База не соответствует согласованной DDL v2.0',503)
        return {'status':'ok','database':'postgresql','schema':version}
    except HTTPException:
        raise
    except SQLAlchemyError:
        fail('PostgreSQL недоступен',503)


def choose_primary_org(organizations):
    if PRIMARY_ORGANIZATION_ID:
        return next((o for o in organizations if o['id']==PRIMARY_ORGANIZATION_ID), None)
    return next((o for o in organizations if
        ('спбгу' in (o.get('short_name') or '').casefold() or 'spbgu' in (o.get('short_name') or '').casefold()) or
        'санкт-петербургский государственный университет' in (o.get('name') or '').casefold()), None) or next(iter(organizations), None)


@app.get('/api/organizations/{organization_id}/theme')
def organization_public_theme(organization_id: int,
                              db: Session = Depends(db_session)):
    theme = row(db, '''SELECT id,name,short_name,city,organization_type,brand_logo_url,
        brand_primary_color,brand_accent_color,brand_background_color,brand_font
        FROM dorm_booking.organizations
        WHERE id=:id AND status='ACTIVE' AND platform_blocked_at IS NULL''',
        id=organization_id)
    if not theme:
        fail('Организация не найдена', 404)
    return theme


@app.get('/api/organizations')
def public_orgs(db: Session = Depends(db_session)):
    organizations = rows(db, """SELECT o.id,o.name,o.short_name,o.organization_type,o.status,
      o.brand_logo_url AS logo_url,o.brand_logo_url,o.city FROM dorm_booking.organizations o
      WHERE o.status='ACTIVE' AND o.platform_blocked_at IS NULL ORDER BY o.short_name""")
    primary = choose_primary_org(organizations)
    for item in organizations:
        item['is_primary'] = bool(primary and item['id']==primary['id'])
    return sorted(organizations, key=lambda o:(not o['is_primary'],(o.get('short_name') or '').casefold()))


@app.get('/api/catalog/cities')
def public_catalog_cities(db:Session=Depends(db_session)):
    return [item['city'] for item in rows(db,"""SELECT DISTINCT o.city
      FROM dorm_booking.organizations o
      WHERE o.status='ACTIVE' AND o.platform_blocked_at IS NULL
        AND NULLIF(btrim(o.city),'') IS NOT NULL
        AND EXISTS (SELECT 1 FROM dorm_booking.buildings b
                    WHERE b.organization_id=o.id AND b.status='ACTIVE')
      ORDER BY o.city""")]


# Public partnership enquiries are not organization accounts and do not grant booking access.
@app.get('/api/partner-applications/universities')
def partner_universities(db: Session=Depends(db_session)):
    return rows(db, """SELECT id,name,short_name FROM dorm_booking.organizations
      WHERE organization_type='UNIVERSITY' AND status='ACTIVE' AND platform_blocked_at IS NULL
      ORDER BY short_name,id""")


class PartnerApplicationIn(BaseModel):
    inviting_organization_id: Optional[int] = None
    organization_name: str = Field(min_length=3, max_length=255)
    organization_type: str
    city: str = Field(min_length=2, max_length=120)
    contact_name: str = Field(min_length=3, max_length=150)
    contact_email: str = Field(min_length=5, max_length=320)
    contact_phone: str = Field(min_length=6, max_length=40)
    website_url: Optional[str] = Field(default=None, max_length=500)
    description: Optional[str] = Field(default=None, max_length=2000)
    consent: bool


@app.post('/api/partner-applications', status_code=201)
def submit_partner_application(body: PartnerApplicationIn, request: Request, db: Session = Depends(db_session)):
    enforce_public_rate_limit(db,request,'partner_application',5,3600)
    if body.organization_type not in ('HOSTEL', 'DORMITORY'):
        fail('Выберите тип партнёра: оператор апартаментов или общежитие', 422)
    if body.inviting_organization_id is not None and not scalar(db, "SELECT 1 FROM dorm_booking.organizations WHERE id=:id AND organization_type='UNIVERSITY' AND status='ACTIVE' AND platform_blocked_at IS NULL", id=body.inviting_organization_id):
        fail('Выберите действующий вуз платформы', 422)
    if not body.consent:
        fail('Необходимо согласие на обработку контактных данных', 422)
    email = body.contact_email.strip().lower()
    if not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', email):
        fail('Укажите корректный email', 422)
    if body.website_url and not re.fullmatch(r'https?://[^\s]+', body.website_url.strip(), re.I):
        fail('Адрес сайта должен начинаться с https:// или http://', 422)
    # An unfinished application from the same partner must not be duplicated.
    existing = scalar(db, """SELECT id FROM dorm_booking.partner_applications
        WHERE lower(contact_email)=:email AND lower(organization_name)=lower(:name)
          AND status IN ('NEW','IN_REVIEW') LIMIT 1""",
        email=email, name=body.organization_name.strip())
    if existing:
        fail('Заявка с такими контактами уже рассматривается', 409)
    try:
        application_id = scalar(db, """INSERT INTO dorm_booking.partner_applications
           (organization_name, organization_type, city, contact_name, contact_email,
            contact_phone, website_url, description, consent_at, inviting_organization_id)
           VALUES (:name,:type,:city,:contact,:email,:phone,:website,:description,now(),:inviter)
           RETURNING id""",
            name=body.organization_name.strip(), type=body.organization_type, inviter=body.inviting_organization_id,
            city=body.city.strip(), contact=body.contact_name.strip(), email=email,
            phone=body.contact_phone.strip(),
            website=(body.website_url or '').strip() or None,
            description=(body.description or '').strip() or None)
        log(db, None, 'PARTNER_APPLICATION_SUBMITTED', 'partner_applications', application_id,
            'Новая заявка на сотрудничество')
        db.commit()
        return {'id': application_id, 'status':'NEW', 'message':'Заявка направлена администратору платформы'}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


def status_catalog(db, domain=None):
    return rows(db, """SELECT domain,code,label_ru,tone,sort_order FROM dorm_booking.status_catalog
      WHERE (CAST(:domain AS text) IS NULL OR domain=:domain) ORDER BY domain,sort_order,code""", domain=domain)


@app.get('/api/statuses')
def get_status_catalog(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    return status_catalog(db)


class PartnerApplicationReview(BaseModel):
    status: str
    review_note: Optional[str] = Field(default=None, max_length=2000)


@app.get('/api/platform/partner-applications')
def platform_partner_applications(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u, 'PLATFORM_ADMIN')
    return rows(db, """SELECT pa.*, (SELECT label_ru FROM dorm_booking.ref_status_partner_application WHERE code=pa.status) AS status_label, rv.login AS reviewed_by_login, COALESCE(inv.short_name,pa.inviting_organization_snapshot) AS inviting_organization_name,
      host.short_name AS host_organization_name,
      COALESCE((SELECT jsonb_agg(jsonb_build_object('id',m.id,'organization_id',m.university_id,
        'organization_name',COALESCE(o.short_name,m.university_snapshot,'Удалённый вуз'),'status',m.status,'status_label',(SELECT label_ru FROM dorm_booking.ref_status_partnership WHERE code=m.status),'status_tone',(SELECT tone FROM dorm_booking.ref_status_partnership WHERE code=m.status),'message',m.message,'reason',m.reason,
        'sent_at',m.sent_at,'responded_at',m.responded_at,'responded_by_login',a.login) ORDER BY m.id)
        FROM dorm_booking.partner_invitations m LEFT JOIN dorm_booking.organizations o ON o.id=m.university_id
        LEFT JOIN dorm_booking.users a ON a.id=m.responded_by WHERE m.application_id=pa.id),'[]'::jsonb) AS invitations
      FROM dorm_booking.partner_applications pa
      LEFT JOIN dorm_booking.users rv ON rv.id=pa.reviewed_by
      LEFT JOIN dorm_booking.organizations inv ON inv.id=pa.inviting_organization_id
      LEFT JOIN dorm_booking.organizations host ON host.id=pa.host_organization_id
      WHERE pa.consent_at IS NOT NULL
      ORDER BY CASE WHEN pa.status='NEW' THEN 0 WHEN pa.status='IN_REVIEW' THEN 1 ELSE 2 END,
        pa.created_at DESC, pa.id DESC""")


@app.put('/api/platform/partner-applications/{application_id}')
def review_partner_application(application_id:int, body:PartnerApplicationReview,
                               db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u, 'PLATFORM_ADMIN')
    if body.status not in ('IN_REVIEW','REJECTED'):
        fail('Неизвестное решение по заявке', 422)
    try:
        record = row(db, """UPDATE dorm_booking.partner_applications
          SET status=:status, review_note=:note, reviewed_by=:user,
              reviewed_at=now(), updated_at=now()
          WHERE id=:id AND status IN ('NEW','IN_REVIEW') AND host_removed_at IS NULL RETURNING id,organization_name,status""",
          id=application_id,status=body.status,note=(body.review_note or '').strip() or None,user=u['id'])
        if not record:
            fail('Заявка не найдена', 404)
        log(db,u,'PARTNER_APPLICATION_REVIEWED','partner_applications',application_id,
            f'Решение по заявке: {body.status}',{'status':body.status})
        db.commit()
        return record
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


class PartnerDispatch(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    university_ids: list[int] = Field(min_length=1, max_length=5000)
    host_organization_id: Optional[int] = None
    review_note: Optional[str] = Field(default=None, max_length=2000)


class PlatformMessageCreate(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    university_ids: list[int] = Field(min_length=1, max_length=500)
    subject: Optional[str] = Field(default=None, max_length=255)


@app.get('/api/platform/messages/organizations')
def platform_message_organizations(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'PLATFORM_ADMIN')
    return rows(db, """SELECT id,name,short_name,city FROM dorm_booking.organizations
      WHERE organization_type='UNIVERSITY' AND status='ACTIVE' AND platform_blocked_at IS NULL
      ORDER BY short_name,name,id""")


@app.get('/api/platform/messages')
def platform_messages(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'PLATFORM_ADMIN')
    return rows(db, """SELECT pm.id,pm.recipient_organization_id AS university_id,
      o.short_name AS university_short_name,o.name AS university_name,
      pm.subject,pm.message,pm.sent_at,pm.read_at
      FROM dorm_booking.platform_messages pm
      JOIN dorm_booking.organizations o ON o.id=pm.recipient_organization_id
      ORDER BY pm.sent_at DESC,pm.id DESC LIMIT 1000""")


@app.post('/api/platform/messages')
def platform_send_message(body:PlatformMessageCreate,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'PLATFORM_ADMIN')
    message=(body.message or '').strip()
    subject=(body.subject or '').strip() or 'Сообщение администратора платформы'
    ids=sorted(set(body.university_ids))
    if not message: fail('Введите текст сообщения',422)
    if not ids: fail('Выберите хотя бы один ВУЗ',422)
    try:
        organizations=rows(db, """SELECT id FROM dorm_booking.organizations
          WHERE id=ANY(:ids) AND organization_type='UNIVERSITY'
            AND status='ACTIVE' AND platform_blocked_at IS NULL
          ORDER BY id FOR SHARE""",ids=ids)
        if len(organizations)!=len(ids):
            fail('Список содержит несуществующий, отключённый или не являющийся ВУЗом объект',422)
        for item in organizations:
            db.execute(text("""INSERT INTO dorm_booking.platform_messages
              (recipient_organization_id,sender_user_id,subject,message)
              VALUES (:org,:sender,:subject,:message)"""),
              {'org':item['id'],'sender':u['id'],'subject':subject,'message':message})
        log(db,u,'PLATFORM_MESSAGE_SENT','platform_messages',None,
            'Сообщение направлено ВУЗам',{'university_ids':ids,'recipients_count':len(ids),'subject':subject})
        db.commit()
        return {'sent':len(ids),'university_ids':ids}
    except HTTPException:
        db.rollback(); raise
    except SQLAlchemyError as exc:
        db.rollback(); raise wrap_db_error(exc)


@app.get('/api/admin/platform-messages')
def organization_platform_messages(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=university_admin(db,u)
    return rows(db, """SELECT pm.id,pm.subject,pm.message,pm.sent_at,pm.read_at,
      sender.login AS sender_login
      FROM dorm_booking.platform_messages pm
      LEFT JOIN dorm_booking.users sender ON sender.id=pm.sender_user_id
      WHERE pm.recipient_organization_id=:org
      ORDER BY pm.sent_at DESC,pm.id DESC""",org=oid)


@app.post('/api/admin/platform-messages/{message_id}/read')
def read_organization_platform_message(message_id:int,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=university_admin(db,u)
    try:
        item=row(db, """UPDATE dorm_booking.platform_messages
          SET read_at=COALESCE(read_at,now())
          WHERE id=:id AND recipient_organization_id=:org
          RETURNING id,read_at""",id=message_id,org=oid)
        if not item: fail('Сообщение не найдено',404)
        log(db,u,'PLATFORM_MESSAGE_READ','platform_messages',message_id,'Сообщение открыто / отмечено прочитанным')
        db.commit()
        return {'ok':True,'id':item['id'],'read_at':item['read_at']}
    except HTTPException:
        db.rollback(); raise
    except SQLAlchemyError as exc:
        db.rollback(); raise wrap_db_error(exc)


@app.get('/api/platform/partner-operators')
def partner_operators(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'PLATFORM_ADMIN')
    return rows(db,"""SELECT id,name,short_name,city FROM dorm_booking.organizations
      WHERE organization_type='APARTMENT_OPERATOR' AND status='ACTIVE' AND platform_blocked_at IS NULL ORDER BY short_name,id""")


@app.post('/api/platform/partner-applications/{application_id}/dispatch')
def dispatch_partner(application_id:int, body:PartnerDispatch,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'PLATFORM_ADMIN')
    message=body.message.strip()
    if not message: fail('Введите текст письма',422)
    ids=sorted(set(body.university_ids))
    try:
        app_row=row(db,"SELECT * FROM dorm_booking.partner_applications WHERE id=:id FOR UPDATE",id=application_id)
        if not app_row or app_row['status']=='REJECTED' or app_row.get('host_removed_at'): fail('Заявка недоступна. Для удалённого партнёра нужна новая заявка.',409)
        universities=rows(db,"""SELECT id FROM dorm_booking.organizations WHERE id=ANY(:ids)
          AND organization_type='UNIVERSITY' AND status='ACTIVE' AND platform_blocked_at IS NULL ORDER BY id FOR SHARE""",ids=ids)
        if len(universities)!=len(ids): fail('В списке есть недоступные вузы',422)
        host=app_row['host_organization_id']
        if host and body.host_organization_id and host!=body.host_organization_id: fail('Оператор уже закреплён',409)
        if not host:
            host=body.host_organization_id
            if not host:
                # Never silently bind to another legal entity with a similar name.
                if scalar(db,"SELECT 1 FROM dorm_booking.organizations WHERE lower(name)=lower(:name) OR lower(short_name)=lower(:name) LIMIT 1",name=app_row['organization_name']):
                    fail('Организация с таким названием уже существует. Выберите существующего оператора.',409)
                host=scalar(db,"""INSERT INTO dorm_booking.organizations(name,short_name,organization_type,city,contact_email,contact_phone,website_url,description)
                  VALUES(:name,:name,'APARTMENT_OPERATOR',:city,:email,:phone,:website,:description) RETURNING id""",
                  name=app_row['organization_name'],city=app_row['city'],email=app_row['contact_email'],phone=app_row['contact_phone'][:32],website=app_row['website_url'],description=app_row['description'])
        if not scalar(db,"SELECT 1 FROM dorm_booking.organizations WHERE id=:id AND organization_type='APARTMENT_OPERATOR' AND status='ACTIVE' AND platform_blocked_at IS NULL FOR SHARE",id=host):
            fail('Выберите активного оператора апартаментов',422)
        # One partner application per operator; multiple universities share its inventory.
        if scalar(db,"SELECT 1 FROM dorm_booking.partner_applications WHERE host_organization_id=:host AND id<>:id LIMIT 1",host=host,id=application_id):
            fail('Оператор уже связан с другой заявкой партнёра',409)
        db.execute(text("""UPDATE dorm_booking.partner_applications SET status='APPROVED',host_organization_id=:host,
          reviewed_by=:actor,reviewed_at=now(),updated_at=now(),review_note=:note WHERE id=:id"""),
          dict(host=host,actor=u['id'],note=body.review_note,id=application_id))
        sent=0
        for university in ids:
            mid=scalar(db,"""INSERT INTO dorm_booking.partner_invitations(application_id,university_id,message,sent_by)
              VALUES(:app,:org,:msg,:actor) ON CONFLICT(application_id,university_id) DO NOTHING RETURNING id""",
              app=application_id,org=university,msg=message,actor=u['id'])
            if mid: sent+=1
        if not sent: fail('Выбранным вузам письма уже отправлены',409)
        log(db,u,'PARTNER_INVITATIONS_SENT','partner_applications',application_id,'Письма вузам',{'university_ids':ids,'sent':sent,'host_organization_id':host})
        db.commit()
        return {'sent':sent,'host_organization_id':host}
    except SQLAlchemyError as exc:
        db.rollback(); raise wrap_db_error(exc)


@app.get('/api/admin/messages')
def admin_partner_messages(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=university_admin(db,u)
    return rows(db,"""SELECT m.id,m.application_id,m.university_id,m.message,m.sent_by,m.sent_at,m.status,(SELECT label_ru FROM dorm_booking.ref_status_partnership WHERE code=m.status) AS status_label,(SELECT tone FROM dorm_booking.ref_status_partnership WHERE code=m.status) AS status_tone,m.reason,m.responded_by,m.responded_at,m.university_snapshot,pa.organization_name,pa.organization_type,pa.city,pa.contact_name,pa.contact_email,
       pa.contact_phone,pa.website_url,pa.description,pa.host_organization_id,pa.status AS application_status,COALESCE(inv.short_name,pa.inviting_organization_snapshot) AS inviting_organization_name,
       a.login AS responded_by_login FROM dorm_booking.partner_invitations m
       JOIN dorm_booking.partner_applications pa ON pa.id=m.application_id
       LEFT JOIN dorm_booking.organizations inv ON inv.id=pa.inviting_organization_id
       LEFT JOIN dorm_booking.organizations host ON host.id=pa.host_organization_id
       LEFT JOIN dorm_booking.users a ON a.id=m.responded_by
       WHERE m.university_id=:org AND (m.status<>'PENDING' OR (
          pa.status='APPROVED' AND pa.host_removed_at IS NULL AND host.organization_type='APARTMENT_OPERATOR'
          AND host.status='ACTIVE' AND host.platform_blocked_at IS NULL)) ORDER BY (m.status='PENDING') DESC,m.sent_at DESC,m.id DESC""",org=oid)


class PartnerDecision(BaseModel):
    status: str
    reason: Optional[str] = Field(default=None,max_length=2000)


@app.post('/api/admin/messages/{message_id}/decision')
def decide_partner_message(message_id:int,body:PartnerDecision,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=university_admin(db,u)
    if u.get('platform_support_mode'): fail('Решение должен принять администратор вуза',403)
    reason = (body.reason or '').strip() or None
    if body.status not in ('ACCEPTED','DECLINED'): fail('Укажите решение',422)
    if body.status == 'DECLINED' and not reason: fail('Укажите причину отказа',422)
    try:
        record=row(db,"""SELECT m.id,pa.host_organization_id FROM dorm_booking.partner_invitations m
          JOIN dorm_booking.partner_applications pa ON pa.id=m.application_id
          JOIN dorm_booking.organizations o ON o.id=m.university_id
          JOIN dorm_booking.organizations h ON h.id=pa.host_organization_id
          WHERE m.id=:id AND m.university_id=:org AND m.status='PENDING' AND pa.status='APPROVED' AND pa.host_removed_at IS NULL
            AND o.organization_type='UNIVERSITY' AND o.status='ACTIVE' AND o.platform_blocked_at IS NULL
            AND h.organization_type='APARTMENT_OPERATOR' AND h.status='ACTIVE' AND h.platform_blocked_at IS NULL
          FOR UPDATE OF m""",id=message_id,org=oid)
        if not record: fail('Сообщение не найдено, уже обработано или партнёр недоступен',409)
        db.execute(text("""UPDATE dorm_booking.partner_invitations SET status=:status,reason=:reason,
          responded_by=:actor,responded_at=now() WHERE id=:id"""),dict(status=body.status,reason=reason,actor=u['id'],id=message_id))
        log(db,u,'PARTNER_INVITATION_DECISION','partner_invitations',message_id,reason or 'Организация присоединена',{'status':body.status,'host_organization_id':record['host_organization_id']})
        db.commit(); return {'ok':True}
    except SQLAlchemyError as exc:
        db.rollback(); raise wrap_db_error(exc)


@app.post('/api/login')
def login(body: LoginInput, response: Response, db: Session = Depends(db_session), request: Request = None):
    if request is not None:
        # Only the login field; never copy the password or the complete input model.
        capture_login_attempt(request, body.login, body.organization_id)
    rate_request = request or Request({'type':'http','method':'POST','path':'/api/login','headers':[],'client':('unknown',0)})
    ip_hash, login_hash = login_rate_keys(rate_request, body.login)
    check_login_rate_limit(db, ip_hash, login_hash)
    # One student login can resolve to several rows: each row is one student-card profile.
    choices = rows(db, """SELECT * FROM dorm_booking.users WHERE lower(login)=lower(:login)
      AND deleted_at IS NULL
      AND ((CAST(:org AS BIGINT) IS NULL AND organization_id IS NULL) OR organization_id=:org)
      ORDER BY id""",
                   login=body.login.strip(), org=body.organization_id)
    student_group_ok = bool(choices) and all(item.get('role') == 'STUDENT' for item in choices)
    if student_group_ok:
        hashes = {item.get('password_hash') for item in choices}
        identities = {(str(item.get('last_name') or '').strip().casefold(),
                       str(item.get('first_name') or '').strip().casefold(),
                       str(item.get('middle_name') or '').strip().casefold(),
                       item.get('gender'), item.get('citizenship_category')) for item in choices}
        student_group_ok = len(hashes) == 1 and len(identities) == 1
    single_nonstudent = len(choices) == 1 and choices[0].get('role') != 'STUDENT'
    candidate_hash = choices[0].get('password_hash') if (student_group_ok or single_nonstudent) else DUMMY_PASSWORD_HASH
    password_ok = verify_hash(body.password, candidate_hash)
    if not (student_group_ok or single_nonstudent) or not password_ok:
        record_login_failure(db, ip_hash, login_hash)
        fail('Неверный логин, пароль или организация', 401)

    if student_group_ok:
        org_id = choices[0]['organization_id']
        normalized_login = choices[0]['login']
        db.execute(text('SELECT pg_advisory_xact_lock(hashtext(:org),hashtext(:login))'),
                   {'org': str(org_id), 'login': normalized_login.casefold()})
        if scalar(db, """SELECT 1 FROM dorm_booking.users WHERE organization_id=:org
            AND lower(login)=lower(:login) AND role='STUDENT' AND deleted_at IS NULL AND status='BLOCKED' LIMIT 1""",
            org=org_id,login=normalized_login):
            fail('Данный аккаунт заблокирован',403)
        db.execute(text("""UPDATE dorm_booking.users SET status='ACTIVE'
            WHERE organization_id=:org AND lower(login)=lower(:login)
              AND role='STUDENT' AND status='PENDING' AND deleted_at IS NULL"""),
                   {'org': org_id, 'login': normalized_login})
        choices = rows(db, """SELECT * FROM dorm_booking.users WHERE organization_id=:org
            AND lower(login)=lower(:login) AND role='STUDENT' AND deleted_at IS NULL
            ORDER BY selected_student_card DESC,id""",
            org=org_id, login=normalized_login)
        active_choices = [item for item in choices if item['status'] == 'ACTIVE']
        if not active_choices:
            if any(item['status'] == 'BLOCKED' for item in choices):
                fail('Данный аккаунт заблокирован', 403)
            fail('Вход для данной учётной записи пока недоступен', 403)
        u = next((item for item in active_choices if item.get('selected_student_card')), active_choices[0])
        if not u.get('selected_student_card'):
            db.execute(text("""UPDATE dorm_booking.users SET selected_student_card=FALSE
                WHERE organization_id=:org AND lower(login)=lower(:login)
                  AND role='STUDENT' AND deleted_at IS NULL"""),
                {'org': org_id, 'login': normalized_login})
            db.execute(text("""UPDATE dorm_booking.users SET selected_student_card=TRUE
                WHERE id=:id AND organization_id=:org AND lower(login)=lower(:login)
                  AND role='STUDENT' AND deleted_at IS NULL"""),
                {'id': u['id'], 'org': org_id, 'login': normalized_login})
            u['selected_student_card'] = True
    else:
        u = choices[0]
        if u.get('deleted_at') or u['status'] == 'BLOCKED':
            fail('Данный аккаунт заблокирован', 403)
        if u['status'] != 'ACTIVE':
            fail('Вход для данной учётной записи пока недоступен', 403)

    if request is not None:
        request.state.audit_actor = {k:u.get(k) for k in ('id','login','role','organization_id')}
        request.state.audit_auth_context = 'credentials_verified'
    if u['organization_id']:
        org = row(db, 'SELECT * FROM dorm_booking.organizations WHERE id=:id', id=u['organization_id'])
        if not org or org['status'] != 'ACTIVE' or org['platform_blocked_at']:
            fail('Организация заблокирована', 403)
    session_id = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    db.execute(text('''INSERT INTO dorm_booking.auth_sessions
        (user_id,session_hash,expires_at,ip_hash,user_agent_hash)
        VALUES (:user,:hash,now()+(:ttl * interval '1 second'),:ip,:ua)'''),
        {'user':u['id'],'hash':session_token_hash(session_id),'ttl':SESSION_TTL,
         'ip':ip_hash,'ua':privacy_hash(request.headers.get('user-agent','')[:300] if request else '', 'user-agent')})
    db.execute(text('''DELETE FROM dorm_booking.auth_sessions
        WHERE expires_at<now()-interval '30 days'
           OR revoked_at<now()-interval '30 days' '''))
    db.execute(text("DELETE FROM dorm_booking.auth_login_failures WHERE attempted_at < now()-interval '24 hours'"))
    db.execute(text('DELETE FROM dorm_booking.auth_login_failures WHERE ip_hash=:ip AND login_hash=:login'),
               {'ip':ip_hash,'login':login_hash})
    set_auth_cookies(response, u, session_id, csrf_token)
    if request is not None:
        request.state.audit_actor = {k:u.get(k) for k in ('id','login','role','organization_id')}
        request.state.audit_auth_context = 'authenticated'
        request.state.auth_identity = {'id':u['id'],'session_id':session_id,'csrf_token':csrf_token}
    log(db, u, 'LOGIN', 'users', u['id'], 'Успешный вход',
        {'student_card_variants': len(choices) if u['role'] == 'STUDENT' else 1})
    db.commit()
    return {'id': u['id'], 'role': u['role'], 'organization_id': u['organization_id'], 'name': u.get('full_name') or ' '.join(str(u.get(k) or '') for k in ('last_name','first_name','middle_name')).strip(), 'csrf_token':csrf_token}


@app.post('/api/logout')
def logout(response: Response, request:Request, db:Session=Depends(db_session)):
    # Revoke privileged support access when the real platform administrator logs out.
    cookie=request.cookies.get(COOKIE)
    if cookie:
        try:
            identity=serializer.loads(cookie,max_age=SESSION_TTL)
            actor_id=int(identity['id'])
            request.state.logout_actor_id=actor_id
            request.state.audit_auth_context='signed_session'
            session_id=identity.get('session_id')
            if session_id:
                db.execute(text('''UPDATE dorm_booking.auth_sessions SET revoked_at=now()
                    WHERE user_id=:actor AND session_hash=:hash AND revoked_at IS NULL'''),
                    {'actor':actor_id,'hash':session_token_hash(session_id)})
            token=identity.get('platform_support_token')
            if token:
                th=hashlib.sha256(str(token).encode()).hexdigest()
                db.execute(text('''UPDATE dorm_booking.platform_support_sessions SET ended_at=now()
                  WHERE token_hash=:token AND actor_user_id=:actor AND ended_at IS NULL'''),
                  {'token':th,'actor':actor_id})
            db.commit()
        except (BadSignature,SignatureExpired,ValueError,KeyError,TypeError):
            db.rollback()
    response.delete_cookie(COOKIE, path='/')
    response.delete_cookie(CSRF_COOKIE, path='/')
    return {'ok': True}


@app.get('/api/csrf')
def csrf_token(request: Request):
    """Return the signed session's CSRF token; protected endpoints still validate the live DB session."""
    cookie=request.cookies.get(COOKIE)
    if not cookie:
        return JSONResponse({'csrf_token':None},headers={'Cache-Control':'private, no-store'})
    try:
        identity=serializer.loads(cookie,max_age=SESSION_TTL)
    except (BadSignature,SignatureExpired):
        return JSONResponse({'csrf_token':None},headers={'Cache-Control':'private, no-store'})
    session_id=identity.get('session_id') if isinstance(identity,dict) else None
    token=identity.get('csrf_token') if isinstance(identity,dict) else None
    if not session_id or not token:
        return JSONResponse({'csrf_token':None},headers={'Cache-Control':'private, no-store'})
    return JSONResponse({'csrf_token':token},headers={'Cache-Control':'private, no-store'})


@app.get('/api/session')
def session_check(u:dict=Depends(current_user)):
    # No profile, ticket list or bookings; the current_user dependency checks
    # durable revocation on every heartbeat.
    return JSONResponse({'ok':True},headers={'Cache-Control':'private, no-store'})


@app.get('/api/me')
def me(u: dict = Depends(current_user),db: Session = Depends(db_session)):
    profile = {k: json_data(v) if isinstance(v,(date,datetime,Decimal)) else v for k,v in u.items()
            if k not in ('password_hash','external_user_id')}
    if not profile.get('full_name'):
        profile['full_name'] = ' '.join(str(profile.get(k) or '') for k in ('last_name','first_name','middle_name')).strip()
    profile['organization_name'] = scalar(db, 'SELECT name FROM dorm_booking.organizations WHERE id=:id',id=u['organization_id']) if u['organization_id'] else None
    profile['organization_type'] = u.get('organization_type')
    profile['organization_short_name'] = scalar(db, 'SELECT short_name FROM dorm_booking.organizations WHERE id=:id',id=u['organization_id']) if u['organization_id'] else None
    if u['role'] == 'STUDENT':
        profile['settlement_restriction'] = student_restriction(db, u) or {'settlement_blocked':False}
        profile['require_student_dormitory_assignment'] = student_dormitory_assignment_required(db, u['organization_id'])
        cards = rows(db, """SELECT id,student_ticket_number,education_basis,study_status,
            study_start_date,study_end_date,faculty,education_program,course_number,
            education_level,study_form,group_name,benefit,selected_student_card,
            allowed_dormitory_group,settlement_start_date,settlement_end_date,settlement_until_study_end
            FROM dorm_booking.users WHERE organization_id=:org AND lower(login)=lower(:login)
              AND role='STUDENT' AND deleted_at IS NULL
            ORDER BY id""",
            org=u['organization_id'], login=u['login'])
        profile['student_cards'] = [{k: json_data(v) if isinstance(v,(date,datetime,Decimal)) else v
                                     for k, v in card.items()} for card in cards]
    return profile


class StudentCardSelectIn(BaseModel):
    student_user_id: int = Field(gt=0)


@app.post('/api/account/student-card/select')
def select_student_card(body: StudentCardSelectIn, request: Request, response: Response,
                        db: Session = Depends(db_session), u: dict = Depends(current_user)):
    roles(u, 'STUDENT')
    fail('Выбор отдельного студенческого билета отключён. Доступ и сроки бронирования рассчитываются по всем билетам логина.', 403)


@app.get('/api/account/booking-rules')
def my_booking_rules(db:Session=Depends(db_session),u:dict=Depends(current_user), building_id: Optional[int]=None, mode: Optional[str]=None, offer_id: Optional[int]=None):
    roles(u,'STUDENT','GUEST')
    if mode is not None or offer_id is not None:
        if not mode or offer_id is None: fail('Укажите вариант размещения',422)
        building_id=require_guest_offer(db,u,mode,offer_id)
    host_org_id = partner_host_id(db, u, building_id) if building_id else None
    value=row(db,"""SELECT start_min_days,start_max_days,paid_max_months,guest_max_days,
        budget_requires_study_end,require_student_dormitory_assignment,cancellation_hours,arrival_schedule_enabled,arrival_schedule,arrival_slot_minutes FROM dorm_booking.booking_rules
        WHERE organization_id=:org""",org=host_org_id or u['organization_id'])
    if not value:
        fail('Правила бронирования ещё не настроены',409)
    value['building_id'] = building_id
    value['today'] = clock_date(db)
    value['min_arrival_date'],value['max_arrival_date']=booking_start_window(value['today'],value)
    value['partner_rules'] = bool(host_org_id)
    if host_org_id:
        value['require_student_dormitory_assignment'] = student_dormitory_assignment_required(db, u['organization_id'])
    return value


def guest_permitted_view_period(db: Session, visitor: dict, start: Optional[date],
                                finish: Optional[date], rules: Optional[dict]):
    """Resolve an actual approved guest stay in the organization's timezone.

    An explicitly selected interval must lie in ONE permission. Without dates
    (e.g. a direct /rooms/ URL), use the next still-bookable permission instead
    of assuming tomorrow. Checkout is an exclusive date and never gains a day.
    """
    earliest = clock_date(db) + timedelta(days=int((rules or {}).get('start_min_days', 1)))
    limit_days = int((rules or {}).get('guest_max_days') or 7)
    args = dict(user=visitor['id'], org=visitor['organization_id'],
                tz=require_env('DEFAULT_TIMEZONE'))
    if start is None:
        access = row(db, """SELECT ga.id,
                (ga.starts_at AT TIME ZONE :tz)::date AS starts,
                (ga.expires_at AT TIME ZONE :tz)::date AS ends
            FROM dorm_booking.guest_accesses ga
            WHERE ga.guest_user_id=:user AND ga.host_organization_id=:org
              AND ga.status='ACTIVE' AND ga.admin_approved_at IS NOT NULL
              AND (ga.expires_at AT TIME ZONE :tz)::date > CAST(:earliest AS date)
            ORDER BY ga.starts_at,ga.id LIMIT 1""", **args, earliest=earliest)
        if not access:
            return earliest, earliest + timedelta(days=limit_days), False
        start = max(earliest, access['starts'])
    else:
        access = row(db, """SELECT ga.id,
                (ga.starts_at AT TIME ZONE :tz)::date AS starts,
                (ga.expires_at AT TIME ZONE :tz)::date AS ends
            FROM dorm_booking.guest_accesses ga
            WHERE ga.guest_user_id=:user AND ga.host_organization_id=:org
              AND ga.status='ACTIVE' AND ga.admin_approved_at IS NOT NULL
              AND (ga.starts_at AT TIME ZONE :tz)::date <= CAST(:start AS date)
              AND (ga.expires_at AT TIME ZONE :tz)::date > CAST(:start AS date)
              AND (CAST(:finish AS date) IS NULL OR
                   (ga.expires_at AT TIME ZONE :tz)::date >= CAST(:finish AS date))
            ORDER BY ga.expires_at,ga.id LIMIT 1""", **args,
            start=start,finish=finish)
        if not access:
            return start, finish or start + timedelta(days=limit_days), False
    actual_finish = finish or min(access['ends'], start + timedelta(days=limit_days))
    eligible = (earliest <= start <= booking_start_window(clock_date(db),rules)[1] and start >= access['starts']
                and actual_finish <= access['ends']
                and actual_finish <= start + timedelta(days=limit_days)
                and actual_finish > start)
    return start, actual_finish, eligible


def personal_view_period(db: Session, visitor: Optional[dict], start: Optional[date] = None,
                         finish: Optional[date] = None, *, host_org_id: Optional[int] = None,
                         building_id: Optional[int] = None) -> tuple[date, date, bool]:
    """Resolve the stay interval from the longest eligible ticket for this building."""
    rules = None
    if visitor and visitor.get('role') in ('STUDENT', 'GUEST'):
        rules = row(db, """SELECT start_min_days,start_max_days,paid_max_months,guest_max_days,
                      budget_requires_study_end,require_student_dormitory_assignment
                      FROM dorm_booking.booking_rules WHERE organization_id=:org""",
                    org=host_org_id or visitor['organization_id'])
    profile_ok = not (visitor and visitor.get('role') in ('STUDENT','GUEST')) or bool(
        visitor.get('gender') in ('MALE','FEMALE') and
        visitor.get('citizenship_category') in ('RUSSIAN','FOREIGN'))
    if visitor and visitor.get('role') == 'GUEST':
        check_in, check_out, access_ok = guest_permitted_view_period(db, visitor, start, finish, rules)
        return check_in, check_out, bool(profile_ok and rules and access_ok)
    default_start = clock_date(db) + timedelta(days=int((rules or {}).get('start_min_days', 1)))
    if visitor and visitor.get('role') == 'STUDENT':
        if not host_org_id and student_restriction(db, visitor):
            fallback_start = start or default_start
            return fallback_start, fallback_start + timedelta(days=30), False
        if not isinstance(db, Session):
            fallback_start = start or default_start
            try:
                fallback_finish, _ = booking_period_for_person(db, visitor, fallback_start, None, host_org_id=host_org_id)
                if isinstance(visitor, dict):
                    visitor['_placement_card'] = visitor
                return fallback_start, fallback_finish, bool(profile_ok and fallback_finish > fallback_start)
            except HTTPException:
                return fallback_start, fallback_start + timedelta(days=30), False
        if host_org_id:
            start = start or default_start
            max_start = clock_date(db) + timedelta(days=int(rules.get('start_max_days') if rules.get('start_max_days') is not None else 7))
            if not default_start <= start <= max_start:
                return start, start + timedelta(days=30), False
            candidates = student_login_booking_candidates(
                db, visitor, start, host_org_id=host_org_id, building_id=building_id)
        elif start is None:
            candidates = student_login_catalog_candidates(
                db, visitor, default_start, building_id=building_id)
        else:
            candidates = student_login_booking_candidates(
                db, visitor, start, building_id=building_id)
        if not candidates:
            fallback_start = start or default_start
            return fallback_start, fallback_start + timedelta(days=30), False
        chosen = candidates[0]
        if isinstance(visitor, dict):
            visitor['_placement_card'] = chosen['card']
        return chosen['start'], chosen['finish'], bool(profile_ok and chosen['finish'] > chosen['start'])
    start = start or default_start
    finish = finish or start + timedelta(days=30)
    return start, finish, bool(profile_ok and finish > start)



def verify_catalog_student_card(visitor: Optional[dict], expected_card_id: Optional[int]):
    """The request can assert, but never change, the authenticated student card."""
    if expected_card_id is None:
        return
    if not visitor:
        fail('Сессия завершена. Войдите снова.', 401)
    if visitor.get('role') != 'STUDENT' or int(visitor['id']) != expected_card_id:
        fail('Выбранный студенческий билет изменился. Обновите страницу или выберите билет в личном кабинете.', 409)


class SearchFilters(BaseModel):
    arrival_window: bool = False  # Catalog browsing, not a single dated quote.
    include_facets: bool = False  # Calculate results and facets together when requested.
    summary_only: bool = False  # Map/list page needs category labels, not individual offers.
    roommate_invitation_id: Optional[int] = Field(default=None, gt=0)
    joint_invitation_ids: list[int] = Field(default_factory=list, max_length=49)
    student_card_id: Optional[int] = Field(default=None, gt=0)
    faculty_id: Optional[int] = Field(default=None, gt=0)
    organization_id: Optional[int] = None
    city: Optional[str] = None
    district: Optional[str] = None
    building_id: Optional[int] = None
    category_id: Optional[int] = None
    capacity: Optional[int] = None
    min_capacity: Optional[int] = Field(default=None, ge=1, le=50)
    max_capacity: Optional[int] = Field(default=None, ge=1, le=50)
    gender: Optional[str] = None
    min_price: float = Field(default=0, ge=0)
    max_price: float = Field(default=20000, ge=0)
    amenities: list[str] = Field(default_factory=list)
    check_in: Optional[date] = None
    check_out: Optional[date] = None
    sort: str = 'price_asc'
    mode: Optional[str] = None
    available_only: bool = False


# Query actual inventory by selected dates (not only currently free beds).
# Anonymous visitors receive only building descriptions from /api/catalog, never tariff or inventory values.
# Before booking, tariff and fee are recalculated for the authenticated person in PostgreSQL.
CATALOG_EXACT = """
 SELECT b.id AS bed_id, bu.id AS building_id,bu.organization_id,bu.name AS building_name,
 bu.address,bu.district,bu.latitude,bu.longitude,bu.description AS building_description,bu.settlement_category,
 o.brand_primary_color AS organization_primary_color, o.brand_logo_url AS organization_logo_url,
 o.short_name AS organization_short_name, o.name AS organization_name,
 CASE WHEN o.organization_type='UNIVERSITY' AND CAST(:access_org AS bigint) IS NOT NULL AND o.id<>:access_org THEN 'UNIVERSITY' ELSE (SELECT pa.organization_type FROM dorm_booking.partner_applications pa WHERE pa.host_organization_id=o.id) END AS partner_type,
 r.id AS room_id,r.room_number,r.capacity,f.id AS floor_id,f.floor_number,
 r.block_id,bl.name AS block_name,c.id AS category_id,c.name AS category_name,
 b.bed_number,'EXACT_BED' AS mode,b.id AS offer_id,
 t.amount AS monthly_amount,t.billing_unit,t.id AS tariff_id,
 b.gender_policy AS gender_policy
 FROM dorm_booking.beds b
 JOIN dorm_booking.rooms r ON r.id=b.room_id AND r.status='ACTIVE'
 JOIN dorm_booking.floors f ON f.id=r.floor_id AND f.status='ACTIVE'
 LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id
 JOIN dorm_booking.buildings bu ON bu.id=r.building_id AND bu.status='ACTIVE'
 JOIN dorm_booking.organizations o ON o.id=bu.organization_id
 JOIN dorm_booking.comfort_categories c ON c.id=r.comfort_category_id AND c.is_active
 JOIN LATERAL (SELECT t0.* FROM dorm_booking.bed_tariff_links assigned
    JOIN dorm_booking.tariffs t0 ON t0.id=assigned.tariff_id
    WHERE assigned.bed_id=b.id AND assigned.organization_id=b.organization_id
      AND t0.status='ACTIVE' AND t0.organization_id=b.organization_id
      AND t0.building_id=r.building_id
    AND t0.comfort_category_id=r.comfort_category_id AND t0.room_capacity=r.capacity
    AND (CAST(:occupant AS varchar) IS NULL OR (t0.occupant_category IN (:occupant,'ANY') AND (CAST(:occupant AS varchar) <> 'GUEST' OR t0.occupant_category='GUEST')))
    AND (CAST(:citizenship AS varchar) IS NULL OR t0.citizenship_category IN (:citizenship,'ANY'))
    AND (t0.season_id IS NULL OR EXISTS (
      SELECT 1 FROM dorm_booking.tariff_seasons ts
      JOIN dorm_booking.tariff_season_months sm ON sm.season_id=ts.id
      WHERE ts.id=t0.season_id AND ts.is_active
        AND sm.month_number=EXTRACT(MONTH FROM CAST(:start AS date))))
    ORDER BY CASE WHEN t0.occupant_category=:occupant THEN 0 ELSE 1 END,
      CASE WHEN t0.citizenship_category=:citizenship THEN 0 ELSE 1 END,
      CASE WHEN t0.season_id IS NOT NULL THEN 0 ELSE 1 END,t0.amount,t0.id LIMIT 1) t ON TRUE
 WHERE b.status='ACTIVE'
 AND o.status='ACTIVE' AND o.platform_blocked_at IS NULL
 AND (bl.id IS NULL OR bl.status='ACTIVE')
 AND COALESCE(b.gender_policy,'CONFLICT')<>'CONFLICT'
 AND (CAST(:access_org AS BIGINT) IS NULL OR dorm_booking.bed_can_book(:access_org,b.id,:guest_only))
 AND (CAST(:organization_id AS BIGINT) IS NULL OR bu.organization_id=:organization_id OR (CAST(:partner_scope AS boolean) AND dorm_booking.building_can_book(:organization_id,bu.id)))
 AND (CAST(:city AS TEXT) IS NULL OR o.city=:city)
 AND (CAST(:guest_only AS BOOLEAN) = FALSE OR bu.allow_guests)
 AND (CAST(:building_id AS BIGINT) IS NULL OR bu.id=:building_id)
 AND (CAST(:district AS TEXT) IS NULL OR bu.district=:district)
 AND (CAST(:category_id AS BIGINT) IS NULL OR c.id=:category_id)
 AND (CAST(:capacity AS SMALLINT) IS NULL OR r.capacity=:capacity)
 AND (CAST(:min_capacity AS SMALLINT) IS NULL OR r.capacity >= :min_capacity)
 AND (CAST(:max_capacity AS SMALLINT) IS NULL OR r.capacity <= :max_capacity)
 AND (CAST(:gender AS varchar) IS NULL OR dorm_booking.bed_allowed_for_gender(b.id,:gender))
 AND (CAST(:occupant AS varchar) IS NULL OR EXISTS (
   SELECT 1 FROM dorm_booking.booking_fee_policies fp
   WHERE fp.organization_id=o.id AND (
      (fp.occupant_category=:occupant AND fp.citizenship_category=:citizenship)
      OR (fp.occupant_category='ANY' AND fp.citizenship_category='ANY'))))
 AND (CAST(:occupant AS varchar) IS NULL OR o.id=:organization_id OR EXISTS (SELECT 1 FROM dorm_booking.booking_rules br
    WHERE br.organization_id=o.id
      AND CAST(:start AS date) BETWEEN (now() AT TIME ZONE 'Europe/Moscow')::date+br.start_min_days AND (now() AT TIME ZONE 'Europe/Moscow')::date+br.start_max_days
      AND (:occupant <> 'PAID' OR CAST(:finish AS date) <= (CAST(:start AS date)+make_interval(months=>br.paid_max_months))::date)
      AND (:occupant <> 'GUEST' OR CAST(:finish AS date)-CAST(:start AS date)<=br.guest_max_days)))
 AND NOT EXISTS(SELECT 1 FROM dorm_booking.gpb_active_bed_holds h WHERE h.bed_id=b.id
   AND daterange(h.check_in,h.check_out,'[)') && daterange(CAST(:start AS date),CAST(:finish AS date),'[)'))
 AND t.amount BETWEEN :min_price AND :max_price
 AND NOT EXISTS(SELECT 1 FROM dorm_booking.bed_periods bp WHERE bp.bed_id=b.id
   AND (bp.status='ACTIVE' OR EXISTS (
     SELECT 1 FROM dorm_booking.bookings bk WHERE bk.bed_period_id=bp.id
       AND bk.status IN ('PENDING_ADMIN','CONFIRMED')))
   AND daterange(bp.check_in_date,bp.check_out_date,'[)')
   && daterange(CAST(:start AS date),CAST(:finish AS date),'[)'))
"""

# Joint search evaluates physical inventory only. Compute the resident gender
# once per room/block, and partner eligibility once per owner, rather than
# calling nested SQL functions for every candidate bed and every card.
JOINT_CATALOG_EXACT = """
 WITH target_rooms AS MATERIALIZED (
   SELECT id,block_id FROM dorm_booking.rooms
   WHERE organization_id=:organization_id
     AND (CAST(:building_id AS bigint) IS NULL OR building_id=:building_id)
 ), resident_gender AS MATERIALIZED (
   SELECT (r.block_id IS NOT NULL) AS is_block, COALESCE(r.block_id,r.id) AS scope_id,
     CASE WHEN count(DISTINCT u.gender) FILTER (WHERE u.gender IN ('MALE','FEMALE'))>1 THEN 'CONFLICT'
          ELSE COALESCE(min(u.gender) FILTER (WHERE u.gender IN ('MALE','FEMALE')),'ANY') END AS policy
   FROM target_rooms r JOIN dorm_booking.beds b ON b.room_id=r.id
   JOIN dorm_booking.bed_periods bp ON bp.bed_id=b.id
   LEFT JOIN dorm_booking.bookings bk ON bk.bed_period_id=bp.id AND bk.status IN ('PENDING_ADMIN','CONFIRMED')
   JOIN dorm_booking.users u ON u.id=COALESCE(bk.person_user_id,bp.existing_user_id)
   WHERE bp.organization_id=:organization_id AND bp.status='ACTIVE' AND bp.check_out_date>(now() AT TIME ZONE 'Europe/Moscow')::date
     AND ((bp.period_type='BOOKING' AND bk.id IS NOT NULL) OR bp.period_type='EXISTING_OCCUPANCY')
   GROUP BY (r.block_id IS NOT NULL),COALESCE(r.block_id,r.id)
 ), owner_access AS MATERIALIZED (
   SELECT dorm_booking.operator_partner_can_book(:access_org,:organization_id) AS operator_allowed,
          dorm_booking.partner_can_book(:access_org,:organization_id) AS transfer_allowed
 ), blocked_beds AS MATERIALIZED (
   -- Separate active occupancy from the defensive fallback for an active
   -- booking whose period has an inconsistent status. This allows partial
   -- indexes on the large historical tables to be used in both branches.
   SELECT bp.bed_id FROM target_rooms r JOIN dorm_booking.beds b ON b.room_id=r.id
   JOIN dorm_booking.bed_periods bp ON bp.bed_id=b.id
   WHERE bp.organization_id=:organization_id AND bp.status='ACTIVE'
     AND daterange(bp.check_in_date,bp.check_out_date,'[)')
       && daterange(CAST(:start AS date),CAST(:finish AS date),'[)')
   UNION
   SELECT bp.bed_id FROM dorm_booking.bookings bk
   JOIN dorm_booking.bed_periods bp ON bp.id=bk.bed_period_id
   JOIN dorm_booking.beds b ON b.id=bp.bed_id
   JOIN target_rooms r ON r.id=b.room_id
   WHERE bp.organization_id=:organization_id
     AND bk.status IN ('PENDING_ADMIN','CONFIRMED') AND bp.status<>'ACTIVE'
     AND daterange(bp.check_in_date,bp.check_out_date,'[)')
       && daterange(CAST(:start AS date),CAST(:finish AS date),'[)')
 )
""" + CATALOG_EXACT.replace(
    "FROM dorm_booking.beds b\n JOIN dorm_booking.rooms r", """FROM dorm_booking.beds b
 JOIN target_rooms target ON target.id=b.room_id
 CROSS JOIN owner_access oa
 LEFT JOIN dorm_booking.university_bed_transfers tr ON tr.bed_id=b.id
 JOIN dorm_booking.rooms r""", 1
).replace(
    "LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id", """LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id
 LEFT JOIN resident_gender rg ON rg.is_block=(r.block_id IS NOT NULL) AND rg.scope_id=COALESCE(r.block_id,r.id)
 LEFT JOIN blocked_beds occupied ON occupied.bed_id=b.id""", 1
).replace(
    "(CAST(:access_org AS BIGINT) IS NULL OR dorm_booking.bed_can_book(:access_org,b.id,:guest_only))",
    "((tr.bed_id IS NULL AND oa.operator_allowed) OR (NOT CAST(:guest_only AS boolean) AND tr.recipient_id=:access_org AND oa.transfer_allowed))", 1
).replace(
    "(CAST(:gender AS varchar) IS NULL OR dorm_booking.bed_allowed_for_gender(b.id,:gender))",
    """(CAST(:gender AS varchar) IS NULL OR
       dorm_booking.combined_gender_policy(ARRAY[bu.gender_policy,f.gender_policy,bl.gender_policy,
           r.gender_policy,b.gender_policy,COALESCE(rg.policy,'ANY')]::varchar[]) IN ('ANY',:gender))""", 1
).replace(
    """NOT EXISTS(SELECT 1 FROM dorm_booking.bed_periods bp WHERE bp.bed_id=b.id
   AND (bp.status='ACTIVE' OR EXISTS (
     SELECT 1 FROM dorm_booking.bookings bk WHERE bk.bed_period_id=bp.id
       AND bk.status IN ('PENDING_ADMIN','CONFIRMED')))
   AND daterange(bp.check_in_date,bp.check_out_date,'[)')
   && daterange(CAST(:start AS date),CAST(:finish AS date),'[)'))""",
    "occupied.bed_id IS NULL", 1
).replace(
    "t.amount BETWEEN :min_price AND :max_price",
    "(t.amount >= :min_price AND (CAST(:max_price AS numeric) IS NULL OR t.amount <= :max_price))", 1
)


class JointCatalogContext:
    """Request-local reuse only: never cache permission or availability across requests.

    Relax display filters for the shared SQL scan, then apply them *before*
    selecting the longest eligible ticket, exactly as the regular search does.
    """
    def __init__(self, db, broad=False):
        self.db = db
        self.broad = broad
        self.cache = {}

    def once(self, key, load):
        if key not in self.cache:
            self.cache[key] = load()
        return self.cache[key]

    def offers(self, parameters):
        p = dict(parameters)
        if self.broad:
            p.update(district=None,building_id=None,category_id=None,capacity=None,
                     min_capacity=None,max_capacity=None,min_price=0,max_price=None)
        key = ('physical',tuple(sorted(p.items())))
        values = self.once(key, lambda: rows(self.db, JOINT_CATALOG_EXACT, **p))
        if not self.broad:
            return values
        return [o for o in values if
            (parameters['district'] is None or o.get('district') == parameters['district'])
            and (parameters['building_id'] is None or o['building_id'] == parameters['building_id'])
            and (parameters['category_id'] is None or o['category_id'] == parameters['category_id'])
            and (parameters['capacity'] is None or o['capacity'] == parameters['capacity'])
            and (parameters['min_capacity'] is None or o['capacity'] >= parameters['min_capacity'])
            and (parameters['max_capacity'] is None or o['capacity'] <= parameters['max_capacity'])
            and parameters['min_price'] <= float(o['monthly_amount']) <= parameters['max_price']]

    def amenities(self, organization_id):
        def load():
            result = {}
            for item in rows(self.db, """SELECT lower(a.code) AS code,av.building_id,av.comfort_category_id,av.room_id
               FROM dorm_booking.amenity_values av JOIN dorm_booking.amenity_definitions a ON a.id=av.amenity_id
               WHERE av.organization_id=:org AND av.is_present AND a.is_active""",org=organization_id):
                for kind in ('building_id','comfort_category_id','room_id'):
                    if item[kind] is not None:
                        result.setdefault((kind,item[kind]),set()).add(item['code'])
            return result
        return self.once(('amenities',organization_id),load)

    def filter_amenities(self, offers, wanted):
        wanted = {code.lower() for code in wanted}
        result = []
        for offer in offers:
            index = self.amenities(offer['organization_id'])
            present = (index.get(('building_id',offer['building_id']),set()) |
                       index.get(('comfort_category_id',offer['category_id']),set()) |
                       index.get(('room_id',offer.get('room_id')),set()))
            if wanted.issubset(present):
                result.append(offer)
        return result


CATALOG_QUOTA = """
 SELECT q.id AS offer_id,q.id AS quota_pool_id,q.building_id,bu.organization_id,
 bu.name AS building_name,bu.address,bu.district,bu.latitude,bu.longitude,
 bu.description AS building_description,bu.settlement_category,o.brand_primary_color AS organization_primary_color,
 o.brand_logo_url AS organization_logo_url,o.short_name AS organization_short_name,o.name AS organization_name,
 (SELECT pa.organization_type FROM dorm_booking.partner_applications pa WHERE pa.host_organization_id=o.id) AS partner_type,
 c.id AS category_id,c.name AS category_name,
 q.room_capacity AS capacity,q.name AS pool_name,q.gender_policy,
 t.amount AS monthly_amount,t.billing_unit,t.id AS tariff_id,'QUOTA' AS mode,q.quantity,
 LEAST(
 (SELECT count(*) FROM dorm_booking.gpb_free_quota_slots(q.id,CAST(:start AS date),CAST(:finish AS date))),
 CASE WHEN q.inventory_mode = 'PHYSICAL' THEN
  (SELECT count(*) FROM dorm_booking.gpb_free_quota_beds(q.id,CAST(:start AS date),CAST(:finish AS date),CAST(:gender AS varchar)))
 ELSE q.quantity END)::integer AS free_quantity
 FROM dorm_booking.quota_pools q
 JOIN dorm_booking.buildings bu ON bu.id=q.building_id AND bu.status='ACTIVE'
 JOIN dorm_booking.organizations o ON o.id=q.organization_id
 JOIN dorm_booking.comfort_categories c ON c.id=q.comfort_category_id AND c.is_active
 JOIN LATERAL (
  SELECT t1.id,t1.amount,t1.billing_unit FROM dorm_booking.tariffs t1
  WHERE EXISTS (SELECT 1 FROM dorm_booking.quota_pool_tariff_links assigned
                WHERE assigned.pool_id=q.id AND assigned.tariff_id=t1.id)
    AND t1.organization_id=q.organization_id
    AND t1.building_id=bu.id AND t1.comfort_category_id=c.id
    AND t1.room_capacity=q.room_capacity AND t1.status='ACTIVE'
    AND (CAST(:occupant AS varchar) IS NULL OR (t1.occupant_category IN (:occupant,'ANY') AND (CAST(:occupant AS varchar) <> 'GUEST' OR t1.occupant_category='GUEST')))
    AND (CAST(:citizenship AS varchar) IS NULL OR t1.citizenship_category IN (:citizenship,'ANY'))
    AND (t1.season_id IS NULL OR EXISTS (
      SELECT 1 FROM dorm_booking.tariff_seasons ts
      JOIN dorm_booking.tariff_season_months sm ON sm.season_id=ts.id
      WHERE ts.id=t1.season_id AND ts.is_active
      AND sm.month_number=EXTRACT(MONTH FROM CAST(:start AS date))))
  ORDER BY CASE WHEN CAST(:occupant AS varchar) IS NULL THEN t1.amount ELSE 0 END,
    CASE WHEN t1.occupant_category=:occupant THEN 0 ELSE 1 END,
    CASE WHEN t1.citizenship_category=:citizenship THEN 0 ELSE 1 END,
    CASE WHEN t1.season_id IS NOT NULL THEN 0 ELSE 1 END,t1.amount,t1.id LIMIT 1
 ) t ON TRUE
 WHERE q.status='ACTIVE' AND o.status='ACTIVE' AND o.platform_blocked_at IS NULL
 AND (CAST(:access_org AS BIGINT) IS NULL OR dorm_booking.operator_partner_can_book(:access_org,q.organization_id))
 AND (CAST(:organization_id AS BIGINT) IS NULL OR q.organization_id=:organization_id OR (CAST(:partner_scope AS boolean) AND dorm_booking.operator_partner_can_book(:organization_id,q.organization_id)))
 AND (CAST(:city AS TEXT) IS NULL OR o.city=:city)
 AND (CAST(:guest_only AS BOOLEAN) = FALSE OR bu.allow_guests)
 AND (CAST(:building_id AS BIGINT) IS NULL OR bu.id=:building_id)
 AND (CAST(:district AS TEXT) IS NULL OR bu.district=:district)
 AND (CAST(:category_id AS BIGINT) IS NULL OR c.id=:category_id)
 AND (CAST(:capacity AS SMALLINT) IS NULL OR q.room_capacity=:capacity)
 AND (CAST(:min_capacity AS SMALLINT) IS NULL OR q.room_capacity >= :min_capacity)
 AND (CAST(:max_capacity AS SMALLINT) IS NULL OR q.room_capacity <= :max_capacity)
 AND (CAST(:gender AS varchar) IS NULL OR q.gender_policy='ANY' OR q.gender_policy=:gender)
 AND (CAST(:gender AS varchar) IS NULL OR bu.gender_policy IS NULL OR bu.gender_policy='ANY' OR bu.gender_policy=:gender)
 AND (q.inventory_mode <> 'PHYSICAL' OR CAST(:gender AS varchar) IS NULL OR EXISTS (
   SELECT 1 FROM dorm_booking.quota_pool_beds linked
   WHERE linked.pool_id=q.id AND dorm_booking.bed_allowed_for_gender(linked.bed_id,:gender)
 ))
 AND (CAST(:occupant AS varchar) IS NULL OR EXISTS (
   SELECT 1 FROM dorm_booking.booking_fee_policies fp
   WHERE fp.organization_id=o.id AND (
      (fp.occupant_category=:occupant AND fp.citizenship_category=:citizenship)
      OR (fp.occupant_category='ANY' AND fp.citizenship_category='ANY'))))
 AND (CAST(:occupant AS varchar) IS NULL OR o.id=:organization_id OR EXISTS (SELECT 1 FROM dorm_booking.booking_rules br
    WHERE br.organization_id=o.id
      AND CAST(:start AS date) BETWEEN (now() AT TIME ZONE 'Europe/Moscow')::date+br.start_min_days AND (now() AT TIME ZONE 'Europe/Moscow')::date+br.start_max_days
      AND (:occupant <> 'PAID' OR CAST(:finish AS date) <= (CAST(:start AS date)+make_interval(months=>br.paid_max_months))::date)
      AND (:occupant <> 'GUEST' OR CAST(:finish AS date)-CAST(:start AS date)<=br.guest_max_days)))
 AND t.amount BETWEEN :min_price AND :max_price
"""


# The tariff is selected before price filtering in both original queries.
# Relax display-only predicates for the shared request-local scan; retain all
# access, tariff, occupancy and technical-period predicates.
def broad_catalog_sql(sql):
    return sql.replace('t.amount BETWEEN :min_price AND :max_price',
        '(t.amount >= :min_price AND (CAST(:max_price AS numeric) IS NULL OR t.amount <= :max_price))')


def catalog_display_match(o, p):
    return ((p['district'] is None or o.get('district') == p['district'])
        and (p['building_id'] is None or o['building_id'] == p['building_id'])
        and (p['category_id'] is None or o['category_id'] == p['category_id'])
        and (p['capacity'] is None or o['capacity'] == p['capacity'])
        and (p['min_capacity'] is None or o['capacity'] >= p['min_capacity'])
        and (p['max_capacity'] is None or o['capacity'] <= p['max_capacity'])
        and p['min_price'] <= float(o['monthly_amount']) <= p['max_price'])


def compact_catalog_result(result):
    for building in result.get('buildings', []):
        building['offers'] = list({o['category_id']: {'category_id': o['category_id'],
            'category_name': o['category_name']} for o in building.get('offers', [])}.values())
    return result


def context_user(request: Request, db: Session):
    if not isinstance(request, Request):
        return None
    try:
        return current_user(request, db)
    except HTTPException:
        return None


def catalog_near_faculty(building, faculty):
    """Same two-kilometre radius as the catalog map; missing campus coordinates impose no filter."""
    def coords(item):
        try:
            lat, lon = float(item['latitude']), float(item['longitude'])
            if math.isfinite(lat) and math.isfinite(lon) and abs(lat) <= 90 and abs(lon) <= 180:
                return math.radians(lat), math.radians(lon)
        except (KeyError, ValueError, TypeError):
            pass
        return None
    campuses = [point for item in faculty.get('buildings', []) if (point := coords(item)) is not None]
    if not campuses:
        return True
    point = coords(building)
    if point is None:
        return False
    lat, lon = point
    for p, q in campuses:
        h = math.sin((p-lat)/2)**2 + math.cos(lat)*math.cos(p)*math.sin((q-lon)/2)**2
        if 6371*2*math.asin(math.sqrt(max(0, min(1, h)))) <= 2:
            return True
    return False


@app.post('/api/catalog')
def catalog(f: SearchFilters, request: Request, db: Session = Depends(db_session)):
    started = perf_counter()
    visitor = context_user(request, db)
    if f.roommate_invitation_id or f.joint_invitation_ids:
        shared = JointCatalogContext(db, broad=f.include_facets)
        result = _catalog(f, request, db, visitor, joint=shared)
        if f.include_facets:
            result['facets'] = _catalog_facets(f, request, db, visitor, joint=shared)
        if f.include_facets or f.summary_only:
            compact_catalog_result(result)
        result['physical_query_count'] = sum(key[0]=='physical' for key in shared.cache)
    else:
        cache = {'broad_display': bool(f.include_facets and visitor is not None)}
        result = _catalog(f, request, db, visitor, request_cache=cache)
        if f.include_facets and visitor is not None:
            result['facets'] = _catalog_facets(f, request, db, visitor, request_cache=cache,
                                              initial_result=result)
        if f.summary_only:
            compact_catalog_result(result)
        result['physical_query_count'] = sum(isinstance(key, tuple) and key[0]=='regular_offers' for key in cache)
    result['search_ms'] = round((perf_counter()-started)*1000,1)
    return result


def roommate_catalog_peer(db, visitor, invitation_id, *, lock=False):
    if not visitor or visitor.get('role') != 'STUDENT':
        fail('Совместный поиск доступен студентам', 403)
    peer = row(db, """SELECT other.* FROM dorm_booking.roommate_invitations i
        JOIN dorm_booking.users sender ON sender.id=i.sender_id
        JOIN dorm_booking.users recipient ON recipient.id=i.recipient_id
        JOIN dorm_booking.users other ON other.id=CASE WHEN lower(sender.login)=lower(:login) THEN recipient.id ELSE sender.id END
        WHERE i.id=:id AND i.organization_id=:org AND i.status='ACCEPTED'
          AND i.sender_login_consent AND i.recipient_login_consent
          AND sender.organization_id=:org AND recipient.organization_id=:org
          AND sender.deleted_at IS NULL AND recipient.deleted_at IS NULL
          AND sender.status='ACTIVE' AND recipient.status='ACTIVE'
          AND sender.role='STUDENT' AND recipient.role='STUDENT'
          AND (lower(sender.login)=lower(:login) OR lower(recipient.login)=lower(:login))
          AND other.organization_id=:org AND other.role='STUDENT' AND other.deleted_at IS NULL
          AND other.status='ACTIVE' AND lower(other.login)<>lower(:login)
          AND other.gender=:gender AND other.gender IN ('MALE','FEMALE')
          AND EXISTS(SELECT 1 FROM dorm_booking.roommate_profiles p WHERE p.user_id=other.id AND p.organization_id=:org AND p.status='APPROVED')""" + (' FOR SHARE OF i' if lock else ''),
        id=invitation_id, org=visitor['organization_id'], login=visitor['login'], gender=visitor.get('gender'))
    if not peer:
        fail('Взаимное согласие недоступно или пол участников не совпадает',403)
    return peer


def joint_group_capacity(db, organization_id):
    # Capacity includes the initiator. No room data -> five people total.
    maximum = scalar(db, """SELECT max(r.capacity) FROM dorm_booking.rooms r
        JOIN dorm_booking.buildings b ON b.id=r.building_id
        WHERE r.organization_id=:org AND r.status='ACTIVE' AND b.status='ACTIVE'""", org=organization_id)
    return min(50, max(1, int(maximum if maximum is not None else 5)))


# Anchor each consent to the actual accounts that sent and answered it. If a
# login is reused after archival, a new account must give fresh consent.
JOINT_INVITE_ANCHORS = """EXISTS(SELECT 1 FROM dorm_booking.users a
    WHERE a.id=i.sender_user_id AND a.organization_id=i.organization_id
      AND lower(a.login)=i.sender_login AND a.role='STUDENT' AND a.status='ACTIVE' AND a.deleted_at IS NULL)
    AND (i.recipient_user_id IS NULL OR EXISTS(SELECT 1 FROM dorm_booking.users a
    WHERE a.id=i.recipient_user_id AND a.organization_id=i.organization_id
      AND lower(a.login)=i.recipient_login AND a.role='STUDENT' AND a.status='ACTIVE' AND a.deleted_at IS NULL))"""


def joint_consent_peers(db, visitor, invitation_ids, *, lock=False):
    if not visitor: fail('Требуется авторизация',401)
    roles(visitor, 'STUDENT')
    if not invitation_ids or len(set(invitation_ids)) != len(invitation_ids) or any(i<=0 for i in invitation_ids):
        fail('Выберите действующие согласия',403)
    org, login = visitor['organization_id'], visitor['login'].lower()
    if len(invitation_ids)+1 > joint_group_capacity(db,org):
        fail('Превышена вместимость группы',422)
    # Authorize *before* reading any profiles or availability. Lock consent rows
    # during quote/creation, so a concurrent revocation cannot pass unnoticed.
    consent = rows(db,"""SELECT id,recipient_login AS peer_login
        FROM dorm_booking.joint_booking_invitations i
        WHERE organization_id=:org AND id=ANY(:ids) AND status='ACCEPTED' AND recipient_user_id IS NOT NULL
          AND sender_login=:login AND expires_at>clock_timestamp() AND """+JOINT_INVITE_ANCHORS+" ORDER BY id" + (' FOR SHARE OF i' if lock else ''),
        org=org,login=login,ids=invitation_ids)
    names=[c['peer_login'] for c in consent]
    if len(consent)!=len(invitation_ids) or len(set(names))!=len(names) or login in names:
        fail('Нет действующего согласия всех участников',403)
    people=rows(db,"""SELECT DISTINCT ON (lower(login)) * FROM dorm_booking.users
        WHERE organization_id=:org AND lower(login)=ANY(:logins) AND role='STUDENT'
          AND deleted_at IS NULL AND status='ACTIVE' ORDER BY lower(login),id""",org=org,logins=names)
    by_login={p['login'].lower():p for p in people}
    if len(by_login)!=len(names) or any(p.get('gender') not in ('MALE','FEMALE') or p.get('gender')!=visitor.get('gender') for p in people):
        fail('Совместное бронирование недоступно для выбранного состава',409)
    return [by_login[n] for n in names]


def catalog_consent_peers(db, visitor, old_id, ids, *, lock=False):
    if old_id and ids:
        fail('Выберите один способ совместного поиска',422)
    if ids:
        return joint_consent_peers(db,visitor,ids,lock=lock)
    if old_id:
        return [roommate_catalog_peer(db,visitor,old_id,lock=True) if lock else roommate_catalog_peer(db,visitor,old_id)]
    return []


class JointInviteIn(BaseModel):
    login: str = Field(min_length=1,max_length=160)


class JointInviteDecision(BaseModel):
    decision: Literal['ACCEPT','DECLINE','REVOKE','DELETE']


@app.get('/api/joint-booking/invitations')
def list_joint_invites(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'STUDENT')
    login=u['login'].lower(); org=u['organization_id']
    items=rows(db,"""SELECT id,CASE WHEN sender_login=:login THEN recipient_login ELSE sender_login END AS peer_login,
        CASE WHEN sender_login=:login THEN 'OUTGOING' ELSE 'INCOMING' END AS direction,
        status,created_at,expires_at,responded_at
        FROM dorm_booking.joint_booking_invitations i WHERE organization_id=:org
          AND (sender_login=:login OR recipient_login=:login)
          AND ((status IN ('PENDING','ACCEPTED','REVOKED') AND expires_at>clock_timestamp())
               OR (status='DECLINED' AND created_at>clock_timestamp()-interval '1 day'))
          AND """+JOINT_INVITE_ANCHORS+" ORDER BY created_at DESC,id DESC",org=org,login=login)
    return {'items':items,'max_people':joint_group_capacity(db,org)}


@app.post('/api/joint-booking/invitations')
def send_joint_invite(body:JointInviteIn,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'STUDENT')
    login=u['login'].lower(); target=body.login.strip().lower(); org=u['organization_id']
    if not target or target==login: fail('Укажите логин другого студента',422)
    # Serialize sends from this login; throttle even unknown/invalid targets.
    db.execute(text('SELECT pg_advisory_xact_lock(hashtext(:org),hashtext(:login))'),{'org':f'joint-invite:{org}','login':login})
    maximum=joint_group_capacity(db,org)-1
    # Expired links no longer occupy the unique slot. Attempts have a separate ledger.
    db.execute(text("""DELETE FROM dorm_booking.joint_booking_invitations
        WHERE organization_id=:org AND sender_login=:login AND status IN ('PENDING','ACCEPTED','REVOKED')
          AND expires_at<=clock_timestamp()"""),{'org':org,'login':login})
    # Revoke stale links for a previously archived account before reusing its login.
    db.execute(text("""UPDATE dorm_booking.joint_booking_invitations i SET status='REVOKED',
          responded_at=clock_timestamp(),expires_at=clock_timestamp()+interval '1 hour'
        WHERE organization_id=:org AND sender_login=:login AND status IN ('PENDING','ACCEPTED')
          AND NOT ("""+JOINT_INVITE_ANCHORS+")"),{'org':org,'login':login})
    counts=row(db,"""SELECT (SELECT count(*) FROM dorm_booking.joint_booking_invite_attempts a
          WHERE a.organization_id=:org AND a.sender_login=:login AND a.created_at>clock_timestamp()-interval '1 day') AS daily,
        count(DISTINCT CASE WHEN sender_login=:login THEN recipient_login ELSE sender_login END)
          FILTER(WHERE expires_at>clock_timestamp() AND (status='ACCEPTED' OR (status='PENDING' AND sender_login=:login))
            AND ("""+JOINT_INVITE_ANCHORS+""")) AS active
        FROM dorm_booking.joint_booking_invitations i WHERE organization_id=:org AND (sender_login=:login OR (recipient_login=:login AND status='ACCEPTED'))""",org=org,login=login)
    if counts['daily']>=max(10,2*maximum): fail('Достигнут дневной лимит приглашений',429)
    if counts['active']>=maximum: fail('Достигнут лимит приглашений. Отзовите ненужные приглашения.',409)
    # Persist the attempt even when the recipient is invalid, so probing is throttled.
    db.execute(text("""INSERT INTO dorm_booking.joint_booking_invite_attempts(organization_id,sender_login)
        VALUES(:org,:login)"""),{'org':org,'login':login})
    peer=row(db,"""SELECT id FROM dorm_booking.users WHERE organization_id=:org AND lower(login)=:target
        AND role='STUDENT' AND status='ACTIVE' AND deleted_at IS NULL
        AND gender=:gender AND gender IN ('MALE','FEMALE') ORDER BY id LIMIT 1""",
        org=org,target=target,gender=u.get('gender'))
    if not peer:
        # Never search another organization: an unknown login and a login in
        # another university deliberately get the same message. The attempt
        # ledger and rate limit apply to both cases.
        exists_here=scalar(db,"""SELECT EXISTS(SELECT 1 FROM dorm_booking.users
            WHERE organization_id=:org AND lower(login)=:target AND deleted_at IS NULL)""",org=org,target=target)
        db.commit()
        if not exists_here:
            fail('Данный логин отсутствует в системе. Проверьте корректность введённых данных.',409)
        fail('Невозможно направить приглашение. Совместное бронирование доступно только активным студентам одного пола внутри вашей организации.',409)
    db.execute(text("""INSERT INTO dorm_booking.joint_booking_invitations(organization_id,sender_user_id,sender_login,recipient_user_id,recipient_login)
        VALUES(:org,:uid,:login,:peer,:target) ON CONFLICT DO NOTHING"""),{'org':org,'uid':u['id'],'login':login,'peer':peer['id'],'target':target})
    db.commit()
    return {'ok':True}


@app.post('/api/joint-booking/invitations/{invitation_id}/decision')
def decide_joint_invite(invitation_id:int,body:JointInviteDecision,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'STUDENT')
    login=u['login'].lower(); org=u['organization_id']
    if body.decision=='DELETE':
        # A participant may remove a revoked link for both parties. No active
        # consent or other user's invitation can be deleted through this route.
        changed=scalar(db,"""DELETE FROM dorm_booking.joint_booking_invitations i
            WHERE id=:id AND organization_id=:org AND status='REVOKED'
              AND (sender_login=:login OR recipient_login=:login)
              AND """+JOINT_INVITE_ANCHORS+' RETURNING id',id=invitation_id,org=org,login=login)
        if not changed: fail('Отозванное приглашение уже удалено или недоступно',409)
        db.commit()
        return {'ok':True}
    if body.decision=='ACCEPT':
        # Enforce the capacity on both sides, including inbound invitations.
        # Take the same per-login locks as sends, in deterministic order.
        invite=row(db,"""SELECT sender_login FROM dorm_booking.joint_booking_invitations i
            WHERE id=:id AND organization_id=:org AND recipient_login=:login
              AND status='PENDING' AND expires_at>clock_timestamp()
              AND EXISTS(SELECT 1 FROM dorm_booking.users a WHERE a.id=i.sender_user_id AND a.gender=:gender AND a.gender IN ('MALE','FEMALE'))
              AND """+JOINT_INVITE_ANCHORS,
            id=invitation_id,org=org,login=login,gender=u.get('gender'))
        if not invite: fail('Приглашение недоступно или срок ответа истёк',409)
        sender=invite['sender_login']
        for name in sorted({login,sender}):
            db.execute(text('SELECT pg_advisory_xact_lock(hashtext(:org),hashtext(:login))'),{'org':f'joint-invite:{org}','login':name})
        max_peers=joint_group_capacity(db,org)-1
        for name,other in ((login,sender),(sender,login)):
            count=scalar(db,"""SELECT count(DISTINCT CASE WHEN sender_login=:login THEN recipient_login ELSE sender_login END)
                FROM dorm_booking.joint_booking_invitations i WHERE organization_id=:org AND status='ACCEPTED' AND expires_at>clock_timestamp()
                  AND ((sender_login=:login AND recipient_login<>:other) OR (recipient_login=:login AND sender_login<>:other))
                  AND """+JOINT_INVITE_ANCHORS,org=org,login=name,other=other)
            if count>=max_peers: fail('Достигнут лимит совместных приглашений',409)
    if body.decision=='REVOKE':
        condition="(sender_login=:login OR recipient_login=:login) AND status IN ('ACCEPTED','PENDING') AND expires_at>clock_timestamp()"
        status='REVOKED'
    else:
        condition="recipient_login=:login AND status='PENDING' AND expires_at>clock_timestamp()"
        status='ACCEPTED' if body.decision=='ACCEPT' else 'DECLINED'
    if status=='ACCEPTED':
        condition+=" AND EXISTS(SELECT 1 FROM dorm_booking.users a WHERE a.id=i.sender_user_id AND a.gender=:gender AND a.gender IN ('MALE','FEMALE'))"
    changed=scalar(db,"""UPDATE dorm_booking.joint_booking_invitations i SET status=:status,responded_at=clock_timestamp(),
        expires_at=CASE WHEN :status IN ('ACCEPTED','REVOKED') THEN clock_timestamp()+interval '1 hour' ELSE expires_at END,
        recipient_user_id=CASE WHEN :status IN ('ACCEPTED','DECLINED') THEN :uid ELSE recipient_user_id END
        WHERE id=:id AND organization_id=:org AND ("""+condition+') AND '+JOINT_INVITE_ANCHORS+' RETURNING id',
        id=invitation_id,org=org,login=login,status=status,uid=u['id'],**({'gender':u.get('gender')} if status=='ACCEPTED' else {}))
    if not changed: fail('Приглашение недоступно или срок ответа истёк',409)
    db.commit()
    return {'ok':True}


def expire_joint_invite_links(db):
    # Expired links cannot authorize a quote or booking even before this cleanup.
    # Skip locked rows so a concurrent booking transaction is never interrupted.
    db.execute(text("""DELETE FROM dorm_booking.joint_booking_invitations WHERE id IN (
        SELECT id FROM dorm_booking.joint_booking_invitations
        WHERE (status IN ('PENDING','ACCEPTED','REVOKED') AND expires_at<=clock_timestamp())
           OR status='EXPIRED'
           OR (status='DECLINED' AND created_at<=clock_timestamp()-interval '1 day')
        FOR UPDATE SKIP LOCKED)"""))
    db.execute(text("""DELETE FROM dorm_booking.joint_booking_invite_attempts
        WHERE created_at<=clock_timestamp()-interval '1 day'"""))


def joint_group_offers(offers, peer_offers, peer_logins):
    """For each anchor, find a distinct-bed matching, not merely a count/intersection."""
    indexes=[]
    for candidates in peer_offers:
        by_room={}
        for o in candidates:
            if o['mode']=='EXACT_BED':
                by_room.setdefault((o['room_id'],o.get('_student_check_in')),set()).add(o['offer_id'])
        indexes.append(by_room)
    result=[]
    for o in offers:
        if o['mode']!='EXACT_BED': continue
        key=(o['room_id'],o.get('_student_check_in'))
        options=[index.get(key,set())-{o['offer_id']} for index in indexes]
        if any(not opts for opts in options) or len(set().union(*options))<len(options): continue
        owner={}
        def augment(i,seen):
            for bed in sorted(options[i]):
                if bed in seen: continue
                seen.add(bed)
                if bed not in owner or augment(owner[bed],seen):
                    owner[bed]=i
                    return True
            return False
        if all(augment(i,set()) for i in sorted(range(len(options)),key=lambda i:len(options[i]))):
            assigned={i:bed for bed,i in owner.items()}
            result.append(dict(o,roommate_assignments=[{'login':name,'bed_id':assigned[i]} for i,name in enumerate(peer_logins)],
                roommate_bed_ids=sorted(owner),roommate_login=peer_logins[0] if len(peer_logins)==1 else None,
                roommate_options=[{'login':name,'bed_ids':sorted(options[i])} for i,name in enumerate(peer_logins)]))
    return result


def joint_room_offers(offers, peer_offers, peer_login):
    # Two distinct physical beds in one room, same arrival day. Each person's
    # own ticket/tariff and complete technical period were checked independently.
    by_room = {}
    for other in peer_offers:
        if other['mode']=='EXACT_BED':
            by_room.setdefault((other['room_id'], other.get('_student_check_in')), []).append(other)
    result=[]
    for offer in offers:
        if offer['mode']!='EXACT_BED': continue
        matches=[other for other in by_room.get((offer['room_id'],offer.get('_student_check_in')), [])
                 if other['offer_id']!=offer['offer_id']]
        if matches:
            result.append(dict(offer, roommate_login=peer_login,
                roommate_bed_ids=[other['offer_id'] for other in matches],
                roommate_options=[{'login':peer_login,'bed_ids':sorted({other['offer_id'] for other in matches})}]))
    return result


def merge_catalog_arrival_days(results, sort):
    """Union physical offers across dates, never sum the same bed/pool per day."""
    buildings = {}
    per_building = {}
    for day, result in results:
        for source in result.get('buildings', []):
            bid = source['id']
            if bid not in buildings:
                buildings[bid] = dict(source, offers=[], free=0, min_price=None, available_arrival_dates=[])
                per_building[bid] = {}
            target = buildings[bid]
            if source.get('category_photos'):
                target.setdefault('category_photos', {}).update(source['category_photos'])
            if not source.get('offers'):
                continue
            if not target['available_arrival_dates']:
                target['check_in'] = source.get('check_in') or day
                target['check_out'] = source.get('check_out') or result.get('check_out')
            target['available_arrival_dates'].append(day)
            for offer in source['offers']:
                key = (offer['mode'], offer['offer_id'])
                count = int(offer.get('free_quantity') if offer.get('free_quantity') is not None else 1)
                old = per_building[bid].get(key)
                price = float(offer['monthly_amount'])
                if old is None:
                    old = dict(offer, check_in=day, check_out=source.get('check_out') or result.get('check_out'),
                               available_arrival_dates=[], _range_count=count)
                    per_building[bid][key] = old
                old['available_arrival_dates'].append(day)
                old['_range_count'] = max(old['_range_count'], count)
                # Retain the earliest valid arrival and its offer attributes.
                if target['min_price'] is None or price < target['min_price']:
                    target['min_price'] = price
                    target['price_unit'] = offer.get('billing_unit','MONTH')
    for bid, target in buildings.items():
        for offer in per_building[bid].values():
            count = offer.pop('_range_count')
            target['free'] += count
            if offer['mode'] == 'QUOTA':
                offer['free_quantity'] = count
            target['offers'].append(offer)
    result = list(buildings.values())
    result.sort(key=lambda b: (b['min_price'] if b['min_price'] is not None else float('inf'))
                if sort.startswith('price') else b['free'], reverse=sort.endswith('desc'))
    return result


def catalog_attach_media(db,result,offers,*,include_categories=True):
    # Real photographs only. Never substitute images of a different building.
    if result:
        photos = rows(db, """SELECT DISTINCT ON (building_id) building_id,relative_path
          FROM dorm_booking.media_files WHERE building_id=ANY(:ids)
          ORDER BY building_id,is_primary DESC,sort_order,id""", ids=[b['id'] for b in result])
        by_building = {p['building_id']:p['relative_path'] for p in photos}
        for item in result:
            path = by_building.get(item['id'])
            item['photo_url'] = media_location(path) if path else None
    if offers and include_categories:
        category_ids=sorted({o['category_id'] for o in offers if o.get('category_id') is not None})
        if category_ids:
            images=rows(db,"""SELECT organization_id,comfort_category_id,relative_path,original_filename
                FROM dorm_booking.media_files WHERE comfort_category_id=ANY(:ids)
                ORDER BY is_primary DESC,sort_order,id""",ids=category_ids)
            grouped={}
            for image in images:
                key=(image['organization_id'],image['comfort_category_id'])
                grouped.setdefault(key,[]).append({'relative_path':media_location(image['relative_path']),
                    'original_filename':image['original_filename']})
            for building in result:
                building['category_photos']={str(o['category_id']):grouped[(building['organization_id'],o['category_id'])]
                    for o in building.get('offers',[]) if (building['organization_id'],o.get('category_id')) in grouped}


def _catalog(f, request, db, visitor, *, raw_offers=False, joint=None, skip_media=False, request_cache=None):
    if not getattr(f,'arrival_window',False) or f.check_in is not None or not visitor or raw_offers:
        return _catalog_on_date(f,request,db,visitor,raw_offers=raw_offers,joint=joint,
                                skip_media=skip_media,request_cache=request_cache)
    if request_cache is None: request_cache={}
    today=clock_date(db)
    # All organizations are limited to 7 days, each daily search independently
    # enforces the host's own arrival window, full technical stay, permissions,
    # tariff and checkout holds. Joint matching takes place BEFORE deduplication.
    daily=[]
    for offset in range(8):
        day=today+timedelta(days=offset)
        current=f.model_copy(update={'check_in':day,'check_out':None})
        result=_catalog_on_date(current,request,db,visitor,joint=joint,
            skip_media=True,request_cache=request_cache)
        # A closed office day is not an arrival opportunity; cache by host.
        visible=[]
        for b in result['buildings']:
            key=('range_schedule',b['organization_id'])
            if key not in request_cache:
                request_cache[key]=row(db,"SELECT arrival_schedule_enabled,arrival_schedule,arrival_slot_minutes FROM dorm_booking.booking_rules WHERE organization_id=:org",org=b['organization_id']) or {}
            config=request_cache[key]
            if config.get('arrival_schedule_enabled') and not arrival_times_for_day(config,day)[0]:
                if not f.available_only:
                    visible.append(dict(b,offers=[],free=0,min_price=None))
            else:
                visible.append(b)
        daily.append((day,dict(result,buildings=visible)))
    buildings=merge_catalog_arrival_days(daily,f.sort)
    if not skip_media:
        catalog_attach_media(db,buildings,[o for b in buildings for o in b['offers']],
                             include_categories=not ((f.roommate_invitation_id or f.joint_invitation_ids) and f.include_facets))
    first=daily[0][1]
    eligible=any(x.get('placement_restriction',{}).get('eligible') for _,x in daily)
    placement=dict(first.get('placement_restriction',{}),eligible=eligible)
    if eligible and not placement.get('settlement_blocked'):
        placement['message']=None
    return {**first,'buildings':buildings,'arrival_window':True,'check_in':today,
            'check_out':today+timedelta(days=7),'total_free':sum(b['free'] for b in buildings),
            'offers_count':sum(len(b['offers']) for b in buildings),'placement_restriction':placement}


def _catalog_on_date(f, request, db, visitor, *, raw_offers=False, joint=None, skip_media=False, request_cache=None):
    verify_catalog_student_card(visitor, f.student_card_id)
    if (f.roommate_invitation_id or f.joint_invitation_ids) and joint is None:
        joint = JointCatalogContext(db)
    if request_cache is None:
        request_cache = {}
    def once(key, load):
        if joint is not None:
            return joint.once(key,load)
        if key not in request_cache:
            request_cache[key] = load()
        return request_cache[key]
    def regular_offers(parameters):
        p = dict(parameters)
        broad = request_cache.get('broad_display', False)
        if broad:
            p.update(district=None,building_id=None,category_id=None,capacity=None,
                     min_capacity=None,max_capacity=None,min_price=0,max_price=None)
        # Student scans are scoped to one owner and have a non-null access org.
        # Use the same set-based occupancy/gender/access query as joint search.
        scoped = (visitor is not None and visitor.get('role') == 'STUDENT'
                  and p['organization_id'] is not None and p['access_org'] is not None
                  and not p['partner_scope'])
        exact = JOINT_CATALOG_EXACT if scoped else CATALOG_EXACT
        key = ('regular_offers', tuple(sorted(p.items())))
        data = once(key, lambda: rows(db, broad_catalog_sql(exact) if broad else exact, **p) +
                    [x for x in rows(db, broad_catalog_sql(CATALOG_QUOTA) if broad else CATALOG_QUOTA, **p)
                     if x['free_quantity'] > 0])
        return [dict(o) for o in data if not broad or catalog_display_match(o,parameters)]
    peers = once(('peers',f.roommate_invitation_id,tuple(f.joint_invitation_ids)),lambda: catalog_consent_peers(db,visitor,f.roommate_invitation_id,f.joint_invitation_ids)) if f.roommate_invitation_id or f.joint_invitation_ids else []
    peer = peers[0] if peers else None  # preserve legacy pair presentation/logic
    if peers:
        occupied_login = once(('occupied_pair',),lambda: scalar(db,"""SELECT EXISTS(SELECT 1 FROM dorm_booking.bookings bk
            JOIN dorm_booking.users p ON p.id=bk.person_user_id
            WHERE p.organization_id=:org AND lower(p.login)=ANY(:logins)
              AND bk.status IN ('PENDING_ADMIN','CONFIRMED') AND bk.actual_check_in_at IS NULL)""",
            org=visitor['organization_id'],logins=[visitor['login'].lower(),*[p['login'].lower() for p in peers]]))
    else:
        occupied_login = False
    if visitor is None:
        # Public visitors can browse building locations, not availability,
        # physical beds, tariff prices, or any offers. Ignore availability filters.
        if f.min_capacity and f.max_capacity and f.min_capacity > f.max_capacity:
            fail('Неверный диапазон вместимости', 422)
        public_org = f.organization_id
        public_city = f.city or None
        # Organization and city selections are cumulative; never discard the
        # explicit organization choice when a city is present.
        public_buildings = rows(db, """SELECT b.id,b.organization_id,b.name,b.address,
            b.district,b.latitude,b.longitude,b.description,
            o.brand_primary_color AS organization_primary_color,o.brand_logo_url AS organization_logo_url,
            o.short_name AS organization_short_name,o.name AS organization_name,
            (SELECT pa.organization_type FROM dorm_booking.partner_applications pa
             WHERE pa.host_organization_id=o.id ORDER BY pa.id DESC LIMIT 1) AS partner_type
            FROM dorm_booking.buildings b
            JOIN dorm_booking.organizations o ON o.id=b.organization_id
            WHERE b.status='ACTIVE' AND o.status='ACTIVE' AND o.platform_blocked_at IS NULL
                    AND (CAST(:organization_id AS bigint) IS NULL OR b.organization_id=:organization_id)
              AND (CAST(:city AS text) IS NULL OR o.city=:city)
              AND (CAST(:building_id AS bigint) IS NULL OR b.id=:building_id)
              AND (CAST(:district AS text) IS NULL OR b.district=:district)
            ORDER BY o.city,b.name,b.id""",
            organization_id=public_org,city=public_city,building_id=f.building_id,district=f.district)
        if public_buildings:
            photos = rows(db, """SELECT DISTINCT ON (building_id) building_id,relative_path
                FROM dorm_booking.media_files WHERE building_id=ANY(:ids)
                ORDER BY building_id,is_primary DESC,sort_order,id""",
                ids=[b['id'] for b in public_buildings])
            by_building = {p['building_id']:p['relative_path'] for p in photos}
            for b in public_buildings:
                path = by_building.get(b['id'])
                b['photo_url'] = media_location(path) if path else None
        return {'buildings':public_buildings, 'public_only':True}
    is_student = bool(visitor and visitor.get('role') == 'STUDENT')
    if is_student:
        home_rules = once(('home_rules',visitor['organization_id']),lambda: row(db, """SELECT start_min_days,start_max_days,paid_max_months,
            budget_requires_study_end,require_student_dormitory_assignment
            FROM dorm_booking.booking_rules WHERE organization_id=:org""", org=visitor['organization_id'])) or {}
        today = once(('today',),lambda: clock_date(db))
        earliest_start, latest_start = booking_start_window(today, home_rules)
        if f.check_in is not None and not earliest_start <= f.check_in <= latest_start and not (getattr(f,'arrival_window',False) or f.building_id):
            fail(f'Дата заселения должна быть в диапазоне {earliest_start.isoformat()} — {latest_start.isoformat()} согласно правилам организации.', 422)
        default_start = earliest_start
        placement_enabled = bool(home_rules.get('require_student_dormitory_assignment'))
        start = f.check_in or default_start
        restriction = once(('restriction',visitor['id']),lambda: student_restriction(db, visitor))
        gender = visitor.get('gender')
        is_guest = False
        selected_org = visitor['organization_id']
        selected_city = None
        partner_scope = True
        args = dict(partner_scope=False,organization_id=selected_org,city=None,guest_only=False,access_org=selected_org,
            district=f.district,building_id=f.building_id,category_id=f.category_id,
            capacity=f.capacity,min_capacity=f.min_capacity,max_capacity=f.max_capacity,
            gender=gender,min_price=f.min_price,max_price=f.max_price,
            occupant=None,citizenship=None,start=start,finish=start+timedelta(days=30))
        def collect_offer_rows(parameters):
            if joint is not None:
                if occupied_login or f.mode == 'QUOTA':
                    return []
                return joint.offers(parameters)
            return regular_offers(parameters)
        if restriction:
            home_candidates = []
        elif f.check_in is not None and not earliest_start <= f.check_in <= latest_start:
            home_candidates = []
        elif f.check_in is None:
            home_candidates = once(('candidates_default',visitor['id'],default_start),lambda: student_login_catalog_candidates(db,visitor,default_start))
        else:
            home_candidates = once(('candidates',visitor['id'],start),lambda: student_login_booking_candidates(db,visitor,start))
        home_periods = {}
        offer_by_key = {}
        if not restriction:
            for candidate in home_candidates:
                card = candidate['card']
                if (peer or raw_offers) and card.get('gender') != gender: continue
                card_policy = candidate['policy']
                params = dict(args, occupant=card['education_basis'],
                    citizenship=card['citizenship_category'],start=candidate['start'],finish=candidate['finish'])
                for offer in collect_offer_rows(params):
                    building_info = {'organization_id':offer['organization_id'],
                        'settlement_category':offer.get('settlement_category'),'gender_policy':'ANY'}
                    allowed, _reason = student_card_building_permission(card,building_info,card_policy,today)
                    if not allowed:
                        continue
                    key = (offer['mode'],offer['offer_id'])
                    existing = offer_by_key.get(key)
                    if existing is None or candidate['finish'] > existing['_student_check_out'] or (
                            candidate['finish'] == existing['_student_check_out'] and candidate['start'] < existing['_student_check_in']):
                        offer_by_key[key] = dict(offer,_student_check_in=candidate['start'],_student_check_out=candidate['finish'])
                    previous = home_periods.get(offer['building_id'])
                    if previous is None or candidate['finish'] > previous[1] or (
                            candidate['finish'] == previous[1] and candidate['start'] < previous[0]):
                        home_periods[offer['building_id']] = (candidate['start'],candidate['finish'])
        if joint is not None:
            partner_hosts = once(('partner_hosts',selected_org),lambda: rows(db, """WITH hosts AS MATERIALIZED (
                SELECT pa.host_organization_id AS id FROM dorm_booking.partner_invitations m
                JOIN dorm_booking.partner_applications pa ON pa.id=m.application_id
                WHERE m.university_id=:org AND pa.host_organization_id<>:org
                UNION SELECT owner_id FROM dorm_booking.university_bed_transfers WHERE recipient_id=:org
                ) SELECT id FROM hosts WHERE dorm_booking.partner_can_book(:org,id)""",org=selected_org))
        else:
            partner_hosts = once(('regular_partner_hosts',selected_org),lambda: rows(db, """SELECT DISTINCT pa.host_organization_id AS id
                FROM dorm_booking.partner_invitations m
                JOIN dorm_booking.partner_applications pa ON pa.id=m.application_id
                WHERE m.university_id=:org AND dorm_booking.partner_can_book(:org,pa.host_organization_id)
                  AND pa.host_organization_id<>:org
                UNION SELECT DISTINCT owner_id AS id FROM dorm_booking.university_bed_transfers
                WHERE recipient_id=:org AND dorm_booking.partner_can_book(:org,owner_id)""", org=selected_org))
        partner_periods = {}
        for host in partner_hosts:
            host_id = int(host['id'])
            host_rules = once(('host_rules',host_id),lambda: row(db, """SELECT start_min_days,start_max_days,paid_max_months,
                guest_max_days,budget_requires_study_end,require_student_dormitory_assignment
                FROM dorm_booking.booking_rules WHERE organization_id=:org""", org=host_id))
            if not host_rules or not once(('partner_allowed',selected_org,host_id),lambda: scalar(db,'SELECT dorm_booking.partner_can_book(:org,:host)',
                                             org=selected_org,host=host_id)):
                continue
            partner_min_days = int(host_rules.get('start_min_days') if host_rules.get('start_min_days') is not None else 1)
            partner_start = f.check_in or (today + timedelta(days=partner_min_days))
            partner_candidates = once(('partner_candidates',visitor['id'],partner_start,host_id),lambda: student_login_booking_candidates(db,visitor,partner_start,host_org_id=host_id))
            if not partner_candidates:
                continue
            max_finish = partner_candidates[0]['finish']
            partner_periods[host_id] = (partner_start,max_finish)
            for candidate in partner_candidates:
                card = candidate['card']
                if (peer or raw_offers) and card.get('gender') != gender: continue
                params = dict(args,organization_id=host_id,partner_scope=False,
                    occupant=card['education_basis'],citizenship=card['citizenship_category'],
                    start=partner_start,finish=candidate['finish'])
                for offer in collect_offer_rows(params):
                    key = (offer['mode'],offer['offer_id'])
                    existing = offer_by_key.get(key)
                    if existing is None or candidate['finish'] > existing['_student_check_out'] or (
                            candidate['finish'] == existing['_student_check_out'] and partner_start < existing['_student_check_in']):
                        offer_by_key[key] = dict(offer,_student_check_in=partner_start,_student_check_out=candidate['finish'])
        offers = list(offer_by_key.values())
        all_periods = list(home_periods.values()) + list(partner_periods.values())
        start = min((period[0] for period in all_periods),default=start)
        finish = max((period[1] for period in all_periods),default=start + timedelta(days=30))
        profile_ok = bool(home_candidates or partner_periods)
        placement = {'enabled':placement_enabled,
            'categories':tuple(sorted({category for candidate in home_candidates for category in candidate['policy'].get('categories',())})),
            'start_date':min((candidate['policy']['start_date'] for candidate in home_candidates if candidate['policy'].get('start_date')),default=None),
            'end_date':max((candidate['policy']['end_date'] for candidate in home_candidates if candidate['policy'].get('end_date')),default=None)}
        placement_period_ok = bool(home_candidates and not restriction)
    else:
        start, finish, profile_ok = personal_view_period(db, visitor, f.check_in, f.check_out)
        if finish <= start:
            fail('Дата выезда должна быть позже заселения')
        occupant = ('GUEST' if visitor and visitor['role'] == 'GUEST' else None)
        gender = visitor.get('gender') if visitor and visitor['role'] in ('STUDENT','GUEST') else (f.gender if not visitor and f.gender in ('MALE','FEMALE') else None)
        is_guest = bool(visitor and visitor['role'] == 'GUEST')
        if visitor and visitor['role'] == 'ORG_ADMIN':
            selected_org = visitor['organization_id']
            selected_city = None
        else:
            selected_org = visitor['organization_id'] if visitor and visitor['role'] in ('STUDENT', 'GUEST') else (None if f.city else f.organization_id)
            selected_city = None if visitor and visitor['role'] in ('STUDENT','GUEST') else f.city
        partner_scope = bool(visitor and visitor['role'] in ('STUDENT','GUEST'))
        args = dict(partner_scope=partner_scope,organization_id=selected_org, city=selected_city, guest_only=is_guest,access_org=selected_org if is_guest else None, district=f.district, building_id=f.building_id,
                    category_id=f.category_id, capacity=f.capacity,
                    min_capacity=f.min_capacity, max_capacity=f.max_capacity,
                    gender=gender, min_price=f.min_price,
                    max_price=f.max_price, occupant=occupant, citizenship=(visitor.get('citizenship_category') if visitor and visitor['role']=='GUEST' else None), start=start, finish=finish)
        restriction = {}
        placement = {'enabled':False}
        placement_period_ok = True
        def collect_offer_rows(parameters):
            return regular_offers(parameters)
        offers = collect_offer_rows(args) if profile_ok else []
        partner_periods = {}
        home_periods = {}
    if f.min_capacity and f.max_capacity and f.min_capacity > f.max_capacity:
        fail('Неверный диапазон вместимости', 422)
    if f.mode in ('QUOTA', 'EXACT_BED'):
        offers = [o for o in offers if o['mode'] == f.mode]
    # Amenities are inherited from category, building, or room; require all selected definitions.
    if f.amenities and joint is not None:
        offers = joint.filter_amenities(offers,f.amenities)
    elif f.amenities:
        offers = once(('regular_amenity_context',),lambda: JointCatalogContext(db)).filter_amenities(offers,f.amenities)
    if raw_offers:
        return offers
    if peer:
        # Active applications exclude the pair even when the ordinary catalog
        # would still list inventory for browsing.
        if occupied_login or not offers:
            offers=[]
        else:
            other_offers=[_catalog(f.model_copy(update={'roommate_invitation_id':None,'joint_invitation_ids':[],'student_card_id':None,
                'faculty_id':None,'mode':'EXACT_BED','available_only':True}),request,db,person,raw_offers=True,joint=joint) for person in peers]
            if len(peers)==1:
                offers=joint_room_offers(offers,other_offers[0],peer['login'])
            else:
                offers=joint_group_offers(offers,other_offers,[person['login'] for person in peers])
    sort = f.sort if f.sort in ('price_asc','price_desc','free_asc','free_desc') else 'price_asc'
    counts = {}
    for offer in offers:
        counts[offer['building_id']] = counts.get(offer['building_id'],0) + (offer.get('free_quantity') or 1)
    offers.sort(key=lambda x: float(x['monthly_amount']) if sort.startswith('price') else counts[x['building_id']],
                reverse=sort.endswith('desc'))
    buildings = {}
    for o in offers:
        building = buildings.setdefault(o['building_id'], dict(id=o['building_id'],organization_id=o['organization_id'],
            name=o['building_name'],address=o.get('address'),district=o.get('district'),
            settlement_category=o.get('settlement_category'),latitude=o.get('latitude'),longitude=o.get('longitude'),description=o.get('building_description'),
            organization_primary_color=o.get('organization_primary_color'),
            organization_logo_url=o.get('organization_logo_url'),
            organization_short_name=o.get('organization_short_name'),
            organization_name=o.get('organization_name'),partner_type=o.get('partner_type'),
            free=0,min_price=float(o['monthly_amount']),price_unit=o.get('billing_unit','MONTH'),offers=[]))
        building['free'] += o.get('free_quantity') or 1
        building['min_price'] = min(building['min_price'],float(o['monthly_amount']))
        building['offers'].append(o)
        if is_student:
            current_period = building.get('check_out')
            offer_finish = o.get('_student_check_out')
            offer_start = o.get('_student_check_in')
            if current_period is None or (offer_finish and offer_finish > current_period) or (
                    offer_finish == current_period and offer_start and offer_start < building.get('check_in',offer_start)):
                building['check_in'] = offer_start or start
                building['check_out'] = offer_finish or finish
    # Show genuine published SPbGU buildings even before rooms/beds/tariffs are imported.
    # No synthetic availability: such buildings have free=0 and min_price=None.
    additional = []
    if not peer and (restriction or not f.available_only):
        additional = rows(db,"""SELECT bu.id,bu.organization_id,bu.name,bu.address,bu.district,
          bu.latitude,bu.longitude,bu.description,bu.settlement_category, org.brand_primary_color AS organization_primary_color,
          org.brand_logo_url AS organization_logo_url,org.short_name AS organization_short_name,org.name AS organization_name,
          CASE WHEN org.organization_type='UNIVERSITY' AND CAST(:organization_id AS bigint) IS NOT NULL AND org.id<>:organization_id THEN 'UNIVERSITY' ELSE (SELECT pa.organization_type FROM dorm_booking.partner_applications pa WHERE pa.host_organization_id=org.id) END AS partner_type FROM dorm_booking.buildings bu
          JOIN dorm_booking.organizations org ON org.id=bu.organization_id
          WHERE bu.status='ACTIVE' AND org.status='ACTIVE' AND org.platform_blocked_at IS NULL
          AND (CAST(:organization_id AS BIGINT) IS NULL OR bu.organization_id=:organization_id OR (CAST(:partner_scope AS boolean) AND dorm_booking.building_can_book(:organization_id,bu.id,:guest_only)))
          AND (CAST(:city AS TEXT) IS NULL OR org.city=:city)
          AND (CAST(:guest_only AS BOOLEAN) = FALSE OR bu.allow_guests)
          AND (CAST(:building_id AS BIGINT) IS NULL OR bu.id=:building_id)
          AND (CAST(:district AS TEXT) IS NULL OR bu.district=:district)
          ORDER BY bu.name""",partner_scope=partner_scope,organization_id=selected_org,city=selected_city,guest_only=is_guest,building_id=f.building_id,district=f.district)
        if is_student:
            eligible_additional = []
            for building in additional:
                if building['organization_id'] == selected_org:
                    if restriction:
                        continue
                    candidates = (student_login_catalog_candidates(db,visitor,default_start,building_id=building['id'])
                                  if f.check_in is None else
                                  student_login_booking_candidates(db,visitor,f.check_in,building_id=building['id']))
                    if not candidates:
                        continue
                    building['_student_check_in'] = candidates[0]['start']
                    building['_student_check_out'] = candidates[0]['finish']
                else:
                    partner_period = partner_periods.get(building['organization_id'])
                    if not partner_period:
                        continue
                    building['_student_check_in'] = partner_period[0]
                    building['_student_check_out'] = partner_period[1]
                eligible_additional.append(building)
            additional = eligible_additional
        elif placement.get('enabled') and not restriction:
            today = clock_date(db)
            additional = [b for b in additional if b['organization_id'] != selected_org or
                          (b.get('settlement_category') in allowed_settlement_categories and placement.get('start_date')
                           and placement.get('end_date') and placement['end_date'] >= max(today, placement['start_date']))]
    for b in additional:
        if (b['id'] not in buildings
                and (restriction or (f.category_id is None and f.capacity is None
                and f.min_capacity is None and f.max_capacity is None and not f.amenities
                and f.min_price == 0 and f.max_price >= 20000))):
            buildings[b['id']] = dict(**b,free=0,min_price=None,offers=[],price_unit='MONTH')
    result = list(buildings.values())
    if f.faculty_id is not None:
        faculty = next((item for item in once(('faculty_directory',visitor['organization_id']),lambda: faculty_directory(db, visitor['organization_id']))
                        if item['id'] == f.faculty_id), None) if visitor.get('organization_id') else None
        if faculty is None:
            fail('Факультет не найден в вашей организации', 422)
        result = [b for b in result if catalog_near_faculty(b, faculty)]
        included = {b['id'] for b in result}
        offers = [o for o in offers if o['building_id'] in included]
    if is_student:
        for item in result:
            if item['organization_id'] == selected_org:
                period = home_periods.get(item['id'])
                if period is None and item.get('_student_check_out'):
                    period = (item.get('_student_check_in') or start,item['_student_check_out'])
            else:
                period = partner_periods.get(item['organization_id'])
            if period and not peer:
                item['check_in'],item['check_out'] = period
            elif peer and item.get('offers'):
                item['check_in'] = item['offers'][0].get('_student_check_in') or start
                item['check_out'] = item['offers'][0].get('_student_check_out') or finish
            item.pop('_student_check_in',None)
            item.pop('_student_check_out',None)
            for offer in item.get('offers',[]):
                offer.pop('_student_check_in',None)
                offer.pop('_student_check_out',None)
    elif placement.get('enabled') or is_guest or getattr(f,'arrival_window',False):
        for item in result:
            item['check_in'], item['check_out'] = ((start, finish) if item['organization_id'] == selected_org
                                                  else partner_periods.get(item['organization_id'], (start, finish)))
    if not skip_media:
        catalog_attach_media(db,result,offers,include_categories=not (peer and f.include_facets))
    result.sort(key=lambda b: (b['min_price'] if b['min_price'] is not None else float('inf')) if sort.startswith('price') else b['free'],reverse=sort.endswith('desc'))
    placement_message = None
    if is_student and placement.get('enabled') and not placement_period_ok:
        placement_message = ('Ни по одному активному студенческому билету не назначен доступ к общежитиям вашей организации на выбранный период. Обратитесь к администратору.'
                             if not placement.get('categories') else
                             'Выбранная дата или период проживания не входит ни в один доступный период по вашим студенческим билетам.')
    elif placement.get('enabled') and not placement_period_ok:
        if not placement.get('categories'):
            placement_message = None
        elif not placement.get('start_date') or not placement.get('end_date'):
            placement_message = 'Для вашего студенческого билета ещё не назначен полный период поселения. Обратитесь к администратору организации.'
        else:
            placement_message = 'Выбранная дата или период проживания не входит в назначенный вам период поселения.'
    if restriction:
        placement_message = ('В общежитиях вашей организации бронирование запрещено: '
                             + restriction['message']
                             + ' Партнёрские общежития доступны для бронирования по правилам партнёров.')
    return {'buildings':result,'offers_count':len(offers),'total_free':sum(b['free'] for b in result),
            'check_in':start,'check_out':finish,'sort':sort,
            'student_card_id':None,
            'roommate_login':peer['login'] if peer and len(peers)==1 else None,
            'roommate_logins':[p['login'] for p in peers],
            'placement_restriction':{'enabled':bool(placement.get('enabled') or restriction),
                'eligible':bool(placement_period_ok and not restriction),'message':placement_message,
                'settlement_blocked':bool(restriction)}}


@app.post('/api/catalog/facets')
def catalog_facets(f: SearchFilters, request: Request, db: Session = Depends(db_session)):
    """Return each catalog filter's choices using every other active filter.

    Reuse the authoritative catalog query so the facet choices follow the same
    ticket-wide permissions, partner rules, dates, inventory and tariff rules
    as the actual search results.
    """
    visitor = context_user(request, db)
    if visitor is None:
        fail('Требуется вход в систему', 401)

    return _catalog_facets(f, request, db, visitor,
        joint=JointCatalogContext(db,broad=True) if (f.roommate_invitation_id or f.joint_invitation_ids) else None,
        request_cache={'broad_display':True})


def _catalog_facets(f, request, db, visitor, *, joint=None, request_cache=None, initial_result=None):
    searches = {f.model_dump_json(): initial_result} if initial_result is not None else {}
    if request_cache is None:
        request_cache = {}
    def search_without(**changes):
        filters = f.model_copy(update=changes)
        key = filters.model_dump_json()
        if key not in searches:
            # Reuse identical variants (e.g. removing an unset filter).
            searches[key] = _catalog(filters,request,db,visitor,joint=joint,skip_media=True,request_cache=request_cache)
        return searches[key]

    district_result = search_without(district=None)
    building_result = search_without(building_id=None)
    category_result = search_without(category_id=None)
    amenity_result = search_without(amenities=[])
    capacity_result = search_without(min_capacity=None, max_capacity=None)
    price_result = search_without(min_price=0, max_price=999999)

    def offer_rows(result):
        return [offer for building in result.get('buildings', [])
                for offer in building.get('offers', [])]

    def building_options(result):
        return sorted(({'id': b['id'], 'name': b['name'],
                        'organization_id': b.get('organization_id'),
                        'district': b.get('district'),
                        'latitude': b.get('latitude'), 'longitude': b.get('longitude')}
                       for b in result.get('buildings', [])),
                      key=lambda b: (str(b.get('name') or '').casefold(), int(b['id'])))

    category_by_id = {}
    for offer in offer_rows(category_result):
        if offer.get('category_id') is not None:
            category_by_id[int(offer['category_id'])] = {
                'id': int(offer['category_id']), 'name': offer.get('category_name') or 'Без категории'}

    amenity_offers = offer_rows(amenity_result)
    organization_ids = sorted({int(o['organization_id']) for o in amenity_offers
                               if o.get('organization_id') is not None})
    building_ids = sorted({int(o['building_id']) for o in amenity_offers
                           if o.get('building_id') is not None})
    category_ids = sorted({int(o['category_id']) for o in amenity_offers
                           if o.get('category_id') is not None})
    room_ids = sorted({int(o['room_id']) for o in amenity_offers
                       if o.get('room_id') is not None})
    amenities = []
    if organization_ids and (building_ids or category_ids or room_ids):
        amenities = rows(db, """SELECT DISTINCT a.id,a.code,a.name,a.amenity_group, av.organization_id,
                av.building_id,av.comfort_category_id,av.room_id
            FROM dorm_booking.amenity_definitions a
            JOIN dorm_booking.amenity_values av ON av.amenity_id=a.id
            WHERE a.is_active AND av.is_present
              AND av.organization_id=ANY(:organizations)
              AND ((av.building_id IS NOT NULL AND av.building_id=ANY(:buildings))
                OR (av.comfort_category_id IS NOT NULL AND av.comfort_category_id=ANY(:categories))
                OR (av.room_id IS NOT NULL AND av.room_id=ANY(:rooms)))
            ORDER BY a.name,a.id""", organizations=organization_ids,
            buildings=building_ids, categories=category_ids, rooms=room_ids)

    wanted = {code.lower() for code in f.amenities}
    amenity_by_code = {}
    amenity_index = {}
    for a in amenities:
        for key in ('building_id','comfort_category_id','room_id'):
            if a[key] is not None:
                amenity_index.setdefault((a['organization_id'],key,a[key]),{})[a['code'].lower()] = a
    for offer in amenity_offers:
        org = offer['organization_id']
        present = dict(amenity_index.get((org,'building_id',offer['building_id']),{}))
        present.update(amenity_index.get((org,'comfort_category_id',offer.get('category_id')),{}))
        present.update(amenity_index.get((org,'room_id',offer.get('room_id')),{}))
        if wanted.issubset(present):
            amenity_by_code.update(present)
    amenities = [{key: a[key] for key in ('id','code','name','amenity_group')}
                 for a in sorted(amenity_by_code.values(), key=lambda item: item['name'].casefold())]
    faculty_options = None
    if visitor.get('organization_id'):
        directory = (joint.once(('faculty_directory',visitor['organization_id']),lambda: faculty_directory(db, visitor['organization_id']))
                     if joint is not None else request_cache.get(('faculty_directory',visitor['organization_id'])))
        if directory is None:
            directory = faculty_directory(db, visitor['organization_id'])
        faculty_options = []
        if directory:
            faculty_result = search_without(faculty_id=None)
            faculty_options = [item['id'] for item in directory
                               if any(catalog_near_faculty(b,item) for b in faculty_result.get('buildings', []))]

    capacity_values = sorted({int(o['capacity']) for o in offer_rows(capacity_result)
                              if o.get('capacity') is not None})
    prices = [float(o['monthly_amount']) for o in offer_rows(price_result)
              if o.get('monthly_amount') is not None]
    districts = sorted({b['district'] for b in district_result.get('buildings', [])
                        if b.get('district')}, key=lambda value: value.casefold())

    return {
        'districts': districts,
        'faculty_ids': faculty_options,
        'buildings': building_options(building_result),
        'categories': sorted(category_by_id.values(), key=lambda item: item['name'].casefold()),
        'amenities': amenities,
        **({'base_amenities': rows(db, """SELECT id,code,name,amenity_group
            FROM dorm_booking.amenity_definitions WHERE is_active
            AND (organization_id IS NULL OR organization_id=:org) ORDER BY name,id""",
            org=visitor['organization_id'])} if joint is not None else {}),
        'capacities': capacity_values,
        'price_min': min(prices) if prices else None,
        'price_max': max(prices) if prices else None,
    }


@app.get('/api/catalog/filters')
def catalog_filters(organization_id: Optional[int] = None, city: Optional[str] = None,
                    request: Request = None, db: Session = Depends(db_session)):
    """Visible, active catalog facets with strict tenant scoping.

    Public callers also receive building->organization/district relationships so
    the interface can cascade the three selectors without inventing results.
    """
    visitor = context_user(request, db)
    if visitor and visitor.get('organization_id'):
        organization_id = visitor['organization_id']
        city = None  # Tenant scope must not be made empty by the global city setting.
    partner_scope = bool(visitor and visitor['role'] in ('STUDENT','GUEST'))
    visible_buildings = rows(db, """SELECT b.id,b.name,b.organization_id,b.district,o.city,b.latitude,b.longitude,b.settlement_category
        FROM dorm_booking.buildings b
        JOIN dorm_booking.organizations o ON o.id=b.organization_id
        WHERE b.status='ACTIVE' AND o.status='ACTIVE'
          AND o.platform_blocked_at IS NULL
          AND (CAST(:org AS BIGINT) IS NULL OR b.organization_id=:org OR (CAST(:partner_scope AS boolean) AND dorm_booking.building_can_book(:org,b.id,:guest)))
          AND (CAST(:city AS TEXT) IS NULL OR o.city=:city)
        ORDER BY o.short_name,b.name,b.id""", org=organization_id,city=city,partner_scope=partner_scope,guest=bool(visitor and visitor['role']=='GUEST'))
    # The public facet set includes only public information. Organizations
    # without buildings are still selectable through the public organizations list.
    placement_enabled = False
    if visitor and visitor.get('role') == 'STUDENT':
        rules = row(db, """SELECT start_min_days,require_student_dormitory_assignment
            FROM dorm_booking.booking_rules WHERE organization_id=:org""",org=visitor['organization_id']) or {}
        placement_enabled = bool(rules.get('require_student_dormitory_assignment'))
        start = clock_date(db) + timedelta(days=int(rules.get('start_min_days') if rules.get('start_min_days') is not None else 1))
        restriction = student_restriction(db,visitor)
        eligible_buildings = []
        for building in visible_buildings:
            if building['organization_id'] == visitor['organization_id']:
                if restriction:
                    continue
                if student_login_catalog_candidates(db,visitor,start,building_id=building['id']):
                    eligible_buildings.append(building)
            else:
                host = int(building['organization_id'])
                host_rules = row(db,"SELECT start_min_days FROM dorm_booking.booking_rules WHERE organization_id=:org",org=host) or {}
                host_start = clock_date(db) + timedelta(days=int(host_rules.get('start_min_days') if host_rules.get('start_min_days') is not None else 1))
                if student_login_catalog_candidates(db,visitor,host_start,host_org_id=host):
                    eligible_buildings.append(building)
        visible_buildings = eligible_buildings
    organizations = (rows(db, """SELECT o.id,COALESCE(NULLIF(o.short_name,''),o.name) AS name,o.city
        FROM dorm_booking.organizations o
        WHERE o.status='ACTIVE' AND o.platform_blocked_at IS NULL
        ORDER BY o.short_name,o.id""") if visitor is None else [])
    return {
        'organizations': organizations,
        'public_buildings': visible_buildings if visitor is None else [],
        'districts':sorted({b['district'] for b in visible_buildings if b.get('district')}),
        'categories':[c for c in rows(db, """SELECT c.id,c.name,c.organization_id
             FROM dorm_booking.comfort_categories c
             JOIN dorm_booking.organizations o ON o.id=c.organization_id
             WHERE c.is_active AND o.status='ACTIVE' AND o.platform_blocked_at IS NULL
               AND (CAST(:org AS BIGINT) IS NULL OR c.organization_id=:org OR (CAST(:partner_scope AS boolean) AND (dorm_booking.operator_partner_can_book(:org,c.organization_id) OR (NOT CAST(:guest AS boolean) AND EXISTS(SELECT 1 FROM dorm_booking.university_transferred_inventory x WHERE x.recipient_id=:org AND x.comfort_category_id=c.id AND dorm_booking.bed_can_book(:org,x.bed_id))))))
             ORDER BY c.name""", org=organization_id,partner_scope=partner_scope,guest=bool(visitor and visitor['role']=='GUEST'))
            if visitor is None or visitor.get('role') != 'STUDENT' or not placement_enabled
            or c['organization_id'] in {b['organization_id'] for b in visible_buildings}],
        'buildings':[{'id':b['id'],'name':b['name'],'organization_id':b['organization_id'],
                      'district':b.get('district'),'latitude':b.get('latitude'),'longitude':b.get('longitude')}
                     for b in visible_buildings],
        'amenities':rows(db, """SELECT id,code,name,amenity_group
             FROM dorm_booking.amenity_definitions
             WHERE is_active AND (organization_id IS NULL OR organization_id=:org)
             ORDER BY name""",org=organization_id),
    }


@app.post('/api/forecast')
def forecast(f: SearchFilters, request: Request, db: Session = Depends(db_session)):
    # Advisory only: future release is not a booking guarantee. Only currently occupied exact beds.
    # Keep the forecast restricted to the administrator's own organization too.
    visitor = context_user(request, db)
    if visitor is None:
        fail('Требуется вход в систему', 401)
    scoped_org = visitor['organization_id'] if visitor and visitor['role'] in ('ORG_ADMIN','STUDENT','GUEST') else (None if f.city else f.organization_id)
    scoped_city = None if visitor and visitor['role'] in ('ORG_ADMIN','STUDENT','GUEST') else f.city
    args = dict(partner_scope=visitor['role'] in ('STUDENT','GUEST'),guest=visitor['role']=='GUEST',org=scoped_org,city=scoped_city,district=f.district,category=f.category_id,
                building=f.building_id,capacity=f.capacity,min_price=f.min_price,max_price=f.max_price)
    data = rows(db, """SELECT bp.check_out_date AS release_date, c.id AS category_id,c.name AS category,
      count(DISTINCT bp.bed_id)::INTEGER AS places FROM dorm_booking.bed_periods bp
      JOIN dorm_booking.beds b ON b.id=bp.bed_id
      JOIN dorm_booking.rooms r ON r.id=b.room_id
      JOIN dorm_booking.buildings bu ON bu.id=r.building_id
      JOIN dorm_booking.organizations org ON org.id=bu.organization_id
      JOIN dorm_booking.comfort_categories c ON c.id=r.comfort_category_id
      WHERE bp.status='ACTIVE' AND bp.check_in_date<=(now() AT TIME ZONE 'Europe/Moscow')::date AND bp.check_out_date>CURRENT_DATE
        AND bp.check_out_date<=(now() AT TIME ZONE 'Europe/Moscow')::date+INTERVAL '7 days' AND b.status='ACTIVE'
        AND org.status='ACTIVE' AND org.platform_blocked_at IS NULL
        AND (CAST(:org AS BIGINT) IS NULL OR (NOT CAST(:partner_scope AS boolean) AND bu.organization_id=:org) OR (CAST(:partner_scope AS boolean) AND dorm_booking.bed_can_book(:org,b.id,:guest)))
        AND (CAST(:city AS TEXT) IS NULL OR org.city=:city)
        AND (CAST(:district AS TEXT) IS NULL OR bu.district=:district)
        AND (CAST(:building AS BIGINT) IS NULL OR bu.id=:building)
        AND (CAST(:category AS BIGINT) IS NULL OR c.id=:category)
        AND (CAST(:capacity AS SMALLINT) IS NULL OR r.capacity=:capacity)
        AND EXISTS (SELECT 1 FROM dorm_booking.bed_tariff_links assigned JOIN dorm_booking.tariffs t ON t.id=assigned.tariff_id WHERE assigned.bed_id=b.id AND assigned.organization_id=b.organization_id
          AND t.building_id=bu.id AND t.comfort_category_id=c.id AND t.room_capacity=r.capacity
          AND t.status='ACTIVE' AND t.amount BETWEEN :min_price AND :max_price)
      GROUP BY bp.check_out_date,c.id,c.name ORDER BY bp.check_out_date,c.name""",**args)
    # Quantitative release forecasts in the same 7 day window.
    qdata = rows(db, """SELECT sp.check_out_date AS release_date,c.id AS category_id,c.name AS category,
      count(DISTINCT sp.slot_id)::INTEGER AS places FROM dorm_booking.quota_slot_periods sp
      JOIN dorm_booking.quota_slots s ON s.id=sp.slot_id
      JOIN dorm_booking.quota_pools q ON q.id=s.pool_id
      JOIN dorm_booking.buildings bu ON bu.id=q.building_id
      JOIN dorm_booking.organizations org ON org.id=bu.organization_id
      JOIN dorm_booking.comfort_categories c ON c.id=q.comfort_category_id
      WHERE sp.status='ACTIVE' AND sp.check_in_date<=(now() AT TIME ZONE 'Europe/Moscow')::date AND sp.check_out_date>(now() AT TIME ZONE 'Europe/Moscow')::date
        AND sp.check_out_date<=(now() AT TIME ZONE 'Europe/Moscow')::date+INTERVAL '7 days' AND q.status='ACTIVE'
        AND org.status='ACTIVE' AND org.platform_blocked_at IS NULL
        AND (CAST(:org AS BIGINT) IS NULL OR q.organization_id=:org OR (CAST(:partner_scope AS boolean) AND dorm_booking.operator_partner_can_book(:org,q.organization_id)))
        AND (CAST(:city AS TEXT) IS NULL OR org.city=:city)
        AND (CAST(:district AS TEXT) IS NULL OR bu.district=:district)
        AND (CAST(:building AS BIGINT) IS NULL OR bu.id=:building)
        AND (CAST(:category AS BIGINT) IS NULL OR c.id=:category)
        AND (CAST(:capacity AS SMALLINT) IS NULL OR q.room_capacity=:capacity)
        AND EXISTS (SELECT 1 FROM dorm_booking.quota_pool_tariff_links assigned
          JOIN dorm_booking.tariffs t ON t.id=assigned.tariff_id
          WHERE assigned.pool_id=q.id AND assigned.organization_id=q.organization_id
          AND t.building_id=q.building_id
          AND t.comfort_category_id=q.comfort_category_id AND t.room_capacity=q.room_capacity
          AND t.status='ACTIVE' AND t.amount BETWEEN :min_price AND :max_price)
      GROUP BY sp.check_out_date,c.id,c.name ORDER BY sp.check_out_date,c.name""",**args)
    aggregate={}
    for r in data+qdata:
        key=(r['release_date'],r['category_id'],r['category'])
        aggregate[key]=aggregate.get(key,0)+r['places']
    return [{'release_date':k[0],'category_id':k[1],'category':k[2], 'places':v}
             for k,v in sorted(aggregate.items())]


def require_guest_building(request: Request, db: Session, building_id: int):
    """Enforce catalog access also on direct building, floor and room URLs."""
    if not hasattr(request,'cookies'): return
    visitor=context_user(request,db)
    if not visitor or visitor['role']=='PLATFORM_ADMIN': return
    allowed=scalar(db,"""SELECT 1 FROM dorm_booking.buildings b JOIN dorm_booking.organizations o ON o.id=b.organization_id
       WHERE b.id=:id AND ((CAST(:admin AS boolean) AND b.organization_id=:org) OR
       (NOT CAST(:admin AS boolean) AND dorm_booking.building_can_book(:org,b.id,:guest)
        AND b.status='ACTIVE' AND o.status='ACTIVE' AND o.platform_blocked_at IS NULL
        AND (NOT CAST(:guest AS boolean) OR b.allow_guests)))""",id=building_id,org=visitor['organization_id'],admin=visitor['role']=='ORG_ADMIN',guest=visitor['role']=='GUEST')
    if not allowed: fail('Объект недоступен вашей организации',403)
    if visitor and visitor.get('role') == 'STUDENT' and not student_restriction(db, visitor):
        enforce_student_settlement_eligibility(db, visitor, building_id)


def require_guest_offer(db: Session, user: dict, mode: str, offer_id: int):
    if mode=='EXACT_BED':
        building_id=scalar(db,"SELECT r.building_id FROM dorm_booking.beds b JOIN dorm_booking.rooms r ON r.id=b.room_id WHERE b.id=:id",id=offer_id)
    elif mode=='QUOTA':
        building_id=scalar(db,"SELECT building_id FROM dorm_booking.quota_pools WHERE id=:id",id=offer_id)
    else: fail('Неверный тип размещения')
    allowed=scalar(db,"""SELECT 1 FROM dorm_booking.buildings b JOIN dorm_booking.organizations o ON o.id=b.organization_id
      WHERE b.id=:id AND b.status='ACTIVE' AND o.status='ACTIVE' AND o.platform_blocked_at IS NULL
        AND dorm_booking.building_can_book(:org,b.id,:guest)
        AND (NOT CAST(:guest AS boolean) OR b.allow_guests)""",id=building_id,org=user['organization_id'],guest=user['role']=='GUEST')
    if not allowed: fail('Предложение недоступно вашей организации',403)
    if mode=='EXACT_BED':
        if not scalar(db,'SELECT dorm_booking.bed_can_book(:org,:bed,:guest)',org=user['organization_id'],bed=offer_id,guest=user['role']=='GUEST'):
            fail('Койко-место недоступно вашей организации',403)
    elif not scalar(db,'SELECT dorm_booking.operator_partner_can_book(:org,organization_id) FROM dorm_booking.quota_pools WHERE id=:id',org=user['organization_id'],id=offer_id):
        fail('Пул недоступен вашей организации',403)
    return int(building_id)


def require_transferred_structure(db, visitor, kind, object_id, building_id):
    if not visitor or visitor.get('role') not in ('STUDENT','GUEST'):
        return
    host=scalar(db,"SELECT organization_id FROM dorm_booking.buildings WHERE id=:id",id=building_id)
    if not host or host==visitor['organization_id']:
        return
    if scalar(db,"SELECT dorm_booking.operator_partner_can_book(:org,:host)",org=visitor['organization_id'],host=host):
        return
    column={'floor':'floor_id','room':'room_id'}[kind]
    if not scalar(db,f"SELECT EXISTS(SELECT 1 FROM dorm_booking.university_transferred_inventory x WHERE x.{column}=:id AND x.recipient_id=:org AND dorm_booking.bed_can_book(:org,x.bed_id,:guest))",id=object_id,org=visitor['organization_id'],guest=visitor['role']=='GUEST'):
        fail('Объект не входит в переданный фонд',403)


@app.get('/api/buildings/{building_id}')
def building_detail(building_id:int, request: Request, db: Session=Depends(db_session)):
    visitor=current_user(request, db)
    require_guest_building(request, db, building_id)
    b=row(db,"""SELECT b.*,o.city AS city,o.organization_type FROM dorm_booking.buildings b
        JOIN dorm_booking.organizations o ON o.id=b.organization_id
        WHERE b.id=:id""",id=building_id)
    if not b:
        fail('Общежитие не найдено',404)
    # Exact-bed navigation is relevant only when independently published beds exist.
    has_exact=bool(scalar(db,'''SELECT EXISTS (
        SELECT 1 FROM dorm_booking.beds bed
        JOIN dorm_booking.rooms r ON r.id=bed.room_id
        JOIN dorm_booking.floors f ON f.id=r.floor_id
        LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id
        WHERE r.building_id=:building AND bed.status='ACTIVE' AND r.status='ACTIVE'
          AND f.status='ACTIVE' AND (bl.id IS NULL OR bl.status='ACTIVE')
          AND NOT EXISTS (SELECT 1 FROM dorm_booking.quota_pool_beds qb WHERE qb.bed_id=bed.id))''',
        building=building_id))
    fs=rows(db,"""SELECT f.id,f.floor_number,f.name,f.gender_policy,f.gender_policy_declared,f.status,
      (SELECT count(*) FROM dorm_booking.rooms r WHERE r.floor_id=f.id)::INTEGER AS rooms_count,
      (SELECT count(*) FROM dorm_booking.available_now_beds a WHERE a.floor_id=f.id)::INTEGER AS exact_free
      FROM dorm_booking.floors f WHERE f.building_id=:id ORDER BY floor_number""",id=building_id)
    if visitor and visitor.get('role')=='STUDENT' and b.get('organization_type')=='UNIVERSITY' and b['organization_id']!=visitor['organization_id']:
        scoped=rows(db,"""SELECT x.floor_id,count(DISTINCT x.room_id)::integer AS rooms_count,
          count(DISTINCT a.bed_id)::integer AS exact_free FROM dorm_booking.university_transferred_inventory x
          LEFT JOIN dorm_booking.available_now_beds a ON a.bed_id=x.bed_id
          WHERE x.building_id=:id AND x.recipient_id=:org AND dorm_booking.bed_can_book(:org,x.bed_id)
          GROUP BY x.floor_id""",id=building_id,org=visitor['organization_id'])
        by_floor={x['floor_id']:x for x in scoped}
        fs=[dict(f,rooms_count=by_floor[f['id']]['rooms_count'],exact_free=by_floor[f['id']]['exact_free']) for f in fs if f['id'] in by_floor]
        has_exact=bool(fs)
    media=rows(db,"""SELECT relative_path,original_filename FROM dorm_booking.media_files
            WHERE building_id=:id ORDER BY is_primary DESC,sort_order,id""",id=building_id)
    for image in media:
        image['relative_path']=media_location(image['relative_path'])
    amenities=rows(db, """SELECT a.id,a.name,a.code,av.quantity,a.unit
       FROM dorm_booking.amenity_values av
       JOIN dorm_booking.amenity_definitions a ON a.id=av.amenity_id
       WHERE av.building_id=:id AND av.is_present AND a.is_active ORDER BY a.name""", id=building_id)
    return {'has_exact_inventory':has_exact,'building':b,'floors':fs,'photos':media,'amenities':amenities}


@app.get('/api/buildings/{building_id}/summary')
def building_floor_summary(building_id:int, request:Request, db:Session=Depends(db_session)):
    current_user(request, db)
    require_guest_building(request, db, building_id)
    building=row(db,"SELECT id,organization_id,name,address FROM dorm_booking.buildings WHERE id=:id",id=building_id)
    if not building: fail('Общежитие не найдено',404)
    return {'building':building}


@app.get('/api/buildings/{building_id}/floor-availability')
def floor_availability(building_id: int, request: Request, db: Session = Depends(db_session),
                       check_in: Optional[date] = None, check_out: Optional[date] = None):
    """Physical floor availability for the same stay as the signed-in person can book."""
    current_user(request, db)
    require_guest_building(request, db, building_id)
    building = row(db, 'SELECT id,status FROM dorm_booking.buildings WHERE id=:id', id=building_id)
    if not building:
        fail('Общежитие не найдено', 404)
    visitor = context_user(request, db)
    start, finish, profile_ok = personal_view_period(db, visitor, check_in, check_out,
        host_org_id=partner_host_id(db, visitor, building_id), building_id=building_id)
    booking_profile = (visitor.get('_placement_card') or visitor) if visitor else {}
    gender = visitor.get('gender') if visitor and visitor['role'] in ('STUDENT','GUEST') else None
    category = ('GUEST' if visitor['role']=='GUEST' else booking_profile.get('education_basis')) if gender else None
    citizenship = booking_profile.get('citizenship_category') if gender else None
    args = dict(id=building_id, start=start, finish=finish, profile_ok=profile_ok,
                gender=gender, org=visitor['organization_id'] if visitor and visitor['role'] in ('STUDENT','GUEST') else None,
                guest=bool(visitor and visitor['role']=='GUEST'),
                category=category, citizenship=citizenship)
    data = rows(db, """WITH room_stats AS (
        SELECT r.floor_id,r.comfort_category_id,
               count(*)::integer AS rooms_count,
               COALESCE(sum(CASE WHEN CAST(:org AS bigint) IS NOT NULL AND r.organization_id<>:org AND NOT dorm_booking.operator_partner_can_book(:org,r.organization_id) THEN
          (SELECT count(*) FROM dorm_booking.beds vb WHERE vb.room_id=r.id AND dorm_booking.bed_can_book(:org,vb.id,:guest)) ELSE r.capacity END),0)::integer AS capacity
        FROM dorm_booking.rooms r WHERE r.building_id=:id AND r.status='ACTIVE'
        AND (CAST(:org AS bigint) IS NULL OR dorm_booking.operator_partner_can_book(:org,r.organization_id) OR EXISTS(SELECT 1 FROM dorm_booking.beds visible WHERE visible.room_id=r.id AND dorm_booking.bed_can_book(:org,visible.id,:guest)))
        GROUP BY r.floor_id,r.comfort_category_id
    ), free_stats AS (
        SELECT r.floor_id,r.comfort_category_id,count(b.id)::integer AS exact_free
        FROM dorm_booking.beds b
        JOIN dorm_booking.rooms r ON r.id=b.room_id AND r.status='ACTIVE'
        JOIN dorm_booking.floors f ON f.id=r.floor_id AND f.status='ACTIVE'
        LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id
        JOIN dorm_booking.buildings bu ON bu.id=r.building_id AND bu.status='ACTIVE'
        JOIN dorm_booking.organizations o ON o.id=bu.organization_id
        JOIN dorm_booking.comfort_categories c ON c.id=r.comfort_category_id AND c.is_active
        WHERE r.building_id=:id AND b.status='ACTIVE' AND o.status='ACTIVE' AND o.platform_blocked_at IS NULL
          AND (bl.id IS NULL OR bl.status='ACTIVE') AND CAST(:profile_ok AS boolean)
          AND (CAST(:gender AS varchar) IS NULL OR dorm_booking.bed_allowed_for_gender(b.id,:gender))
          AND (CAST(:org AS BIGINT) IS NULL OR dorm_booking.bed_can_book(:org,b.id,:guest))
          AND (CAST(:guest AS boolean)=FALSE OR bu.allow_guests)
          AND EXISTS (SELECT 1 FROM dorm_booking.bed_tariff_links assigned JOIN dorm_booking.tariffs t ON t.id=assigned.tariff_id WHERE assigned.bed_id=b.id AND assigned.organization_id=b.organization_id
            AND t.building_id=bu.id AND t.comfort_category_id=r.comfort_category_id AND t.room_capacity=r.capacity
            AND t.status='ACTIVE'
            AND (CAST(:category AS varchar) IS NULL OR (t.occupant_category IN (:category,'ANY') AND (CAST(:category AS varchar) <> 'GUEST' OR t.occupant_category='GUEST')))
            AND (CAST(:citizenship AS varchar) IS NULL OR t.citizenship_category IN (:citizenship,'ANY'))
            AND (t.season_id IS NULL OR EXISTS (
               SELECT 1 FROM dorm_booking.tariff_seasons ts
               JOIN dorm_booking.tariff_season_months sm ON sm.season_id=ts.id
               WHERE ts.id=t.season_id AND ts.is_active
                 AND sm.month_number=EXTRACT(MONTH FROM CAST(:start AS date)))))
          AND (CAST(:category AS varchar) IS NULL OR EXISTS (
            SELECT 1 FROM dorm_booking.booking_fee_policies fp WHERE fp.organization_id=b.organization_id
              AND ((fp.occupant_category=:category AND fp.citizenship_category=:citizenship)
               OR (fp.occupant_category='ANY' AND fp.citizenship_category='ANY'))))
          AND NOT EXISTS (SELECT 1 FROM dorm_booking.gpb_active_bed_holds h WHERE h.bed_id=b.id
            AND daterange(h.check_in,h.check_out,'[)') && daterange(CAST(:start AS date),CAST(:finish AS date),'[)'))
          AND NOT EXISTS (SELECT 1 FROM dorm_booking.bed_periods bp WHERE bp.bed_id=b.id
            AND (bp.status='ACTIVE' OR EXISTS (SELECT 1 FROM dorm_booking.bookings bk
                 WHERE bk.bed_period_id=bp.id AND bk.status IN ('PENDING_ADMIN','CONFIRMED')))
            AND daterange(bp.check_in_date,bp.check_out_date,'[)')
                && daterange(CAST(:start AS date),CAST(:finish AS date),'[)'))
        GROUP BY r.floor_id,r.comfort_category_id
    )
    SELECT f.id AS floor_id,f.floor_number,f.gender_policy,
           c.id AS category_id,c.name AS category_name,
           COALESCE(rs.rooms_count,0) AS rooms_count,COALESCE(rs.capacity,0) AS capacity,
           COALESCE(fs.exact_free,0) AS free
    FROM dorm_booking.floors f
    LEFT JOIN room_stats rs ON rs.floor_id=f.id
    LEFT JOIN free_stats fs ON fs.floor_id=f.id AND fs.comfort_category_id IS NOT DISTINCT FROM rs.comfort_category_id
    LEFT JOIN dorm_booking.comfort_categories c ON c.id=rs.comfort_category_id
    WHERE f.building_id=:id AND f.status='ACTIVE'
    AND (CAST(:org AS bigint) IS NULL OR dorm_booking.operator_partner_can_book(:org,f.organization_id) OR EXISTS(SELECT 1 FROM dorm_booking.rooms visible_r JOIN dorm_booking.beds visible ON visible.room_id=visible_r.id WHERE visible_r.floor_id=f.id AND dorm_booking.bed_can_book(:org,visible.id,:guest)))
    ORDER BY f.floor_number,c.name NULLS LAST""", **args)
    floors = {}
    for item in data:
        floor = floors.setdefault(item['floor_id'], {'id':item['floor_id'],
            'floor_number':item['floor_number'], 'gender_policy':item['gender_policy'],
            'total_free':0, 'total_capacity':0,'rooms_count':0,'categories':[]})
        floor['rooms_count'] += item['rooms_count']
        floor['total_capacity'] += item['capacity']
        floor['total_free'] += item['free']
        if item['category_id'] is not None:
            floor['categories'].append({'category_id':item['category_id'],
                'category_name':item['category_name'], 'free':item['free'],
                'capacity':item['capacity'], 'rooms_count':item['rooms_count']})
    return {'building_id':building_id, 'metric':'personal_stay_exact_beds',
            'check_in':start,'check_out':finish,'floors':list(floors.values())}


@app.get('/api/floors/{floor_id}/plan')
def floor_plan(floor_id: int, request: Request, db: Session = Depends(db_session),
               check_in: Optional[date] = None, check_out: Optional[date] = None):
    current_user(request, db)
    require_guest_building(request, db, scalar(db,
       'SELECT building_id FROM dorm_booking.floors WHERE id=:id',id=floor_id))
    floor = row(db,'SELECT * FROM dorm_booking.floors WHERE id=:id',id=floor_id)
    if not floor:
        fail('Этаж не найден',404)
    visitor = context_user(request, db)
    require_transferred_structure(db,visitor,'floor',floor_id,floor['building_id'])
    start, finish, profile_ok = personal_view_period(db, visitor, check_in, check_out,
        host_org_id=partner_host_id(db, visitor, floor['building_id']), building_id=floor['building_id'])
    booking_profile = (visitor.get('_placement_card') or visitor) if visitor else {}
    gender = visitor.get('gender') if visitor and visitor['role'] in ('STUDENT','GUEST') else None
    category = ('GUEST' if visitor['role']=='GUEST' else booking_profile.get('education_basis')) if gender else None
    citizenship = booking_profile.get('citizenship_category') if gender else None
    rs=rows(db,"""SELECT r.id,r.room_number,r.capacity,r.gender_policy,r.block_id,
         bl.name AS block_name,c.name AS category_name,c.id AS category_id,
         (SELECT MIN(room_tariff.amount)::numeric
          FROM dorm_booking.beds price_b
          JOIN LATERAL (
            SELECT t0.amount
            FROM dorm_booking.bed_tariff_links price_link
            JOIN dorm_booking.tariffs t0 ON t0.id=price_link.tariff_id
            WHERE price_link.bed_id=price_b.id AND price_link.organization_id=price_b.organization_id
              AND t0.organization_id=price_b.organization_id AND t0.building_id=r.building_id
              AND t0.comfort_category_id=r.comfort_category_id AND t0.room_capacity=r.capacity
              AND t0.status='ACTIVE' AND t0.billing_unit='MONTH'
              AND (CAST(:category AS varchar) IS NULL OR
                   (t0.occupant_category IN (:category,'ANY') AND
                    (CAST(:category AS varchar) <> 'GUEST' OR t0.occupant_category='GUEST')))
              AND (CAST(:citizenship AS varchar) IS NULL OR t0.citizenship_category IN (:citizenship,'ANY'))
              AND (t0.season_id IS NULL OR EXISTS (
                SELECT 1 FROM dorm_booking.tariff_seasons ts
                JOIN dorm_booking.tariff_season_months sm ON sm.season_id=ts.id
                WHERE ts.id=t0.season_id AND ts.is_active
                  AND sm.month_number=EXTRACT(MONTH FROM CAST(:start AS date))))
            ORDER BY CASE WHEN t0.occupant_category=:category THEN 0 ELSE 1 END,
              CASE WHEN t0.citizenship_category=:citizenship THEN 0 ELSE 1 END,
              CASE WHEN t0.season_id IS NOT NULL THEN 0 ELSE 1 END,t0.amount,t0.id
            LIMIT 1
          ) room_tariff ON TRUE
          WHERE price_b.room_id=r.id AND price_b.status='ACTIVE'
            AND (CAST(:gender AS varchar) IS NULL OR dorm_booking.bed_allowed_for_gender(price_b.id,:gender))
            AND (CAST(:org AS BIGINT) IS NULL OR dorm_booking.bed_can_book(:org,price_b.id,:guest))
            AND (CAST(:category AS varchar) IS NULL OR EXISTS (
              SELECT 1 FROM dorm_booking.booking_fee_policies fp
              WHERE fp.organization_id=price_b.organization_id AND
                ((fp.occupant_category=:category AND fp.citizenship_category=:citizenship)
                 OR (fp.occupant_category='ANY' AND fp.citizenship_category='ANY'))))
         ) AS monthly_amount,
         (SELECT count(*) FROM dorm_booking.beds bed
          JOIN dorm_booking.buildings bu ON bu.id=r.building_id AND bu.status='ACTIVE'
          JOIN dorm_booking.organizations o ON o.id=bu.organization_id
          WHERE bed.room_id=r.id AND bed.status='ACTIVE'
          AND (bl.id IS NULL OR bl.status='ACTIVE')
          AND o.status='ACTIVE' AND o.platform_blocked_at IS NULL
          AND CAST(:profile_ok AS boolean)
          AND (CAST(:gender AS varchar) IS NULL OR dorm_booking.bed_allowed_for_gender(bed.id,:gender))
          AND (CAST(:org AS BIGINT) IS NULL OR dorm_booking.bed_can_book(:org,bed.id,:guest))
          AND (CAST(:guest AS boolean)=FALSE OR bu.allow_guests)
          AND EXISTS(SELECT 1 FROM dorm_booking.bed_tariff_links assigned
              JOIN dorm_booking.tariffs t ON t.id=assigned.tariff_id
              WHERE assigned.bed_id=bed.id AND assigned.organization_id=bed.organization_id AND t.building_id=bu.id AND t.comfort_category_id=r.comfort_category_id
              AND t.room_capacity=r.capacity AND t.status='ACTIVE'
              AND (CAST(:category AS varchar) IS NULL OR (t.occupant_category IN (:category,'ANY') AND (CAST(:category AS varchar) <> 'GUEST' OR t.occupant_category='GUEST')))
              AND (CAST(:citizenship AS varchar) IS NULL OR t.citizenship_category IN (:citizenship,'ANY'))
              AND (t.season_id IS NULL OR EXISTS (
                SELECT 1 FROM dorm_booking.tariff_seasons ts
                JOIN dorm_booking.tariff_season_months sm ON sm.season_id=ts.id
                WHERE ts.id=t.season_id AND ts.is_active
                  AND sm.month_number=EXTRACT(MONTH FROM CAST(:start AS date)))))
          AND (CAST(:category AS varchar) IS NULL OR EXISTS (
              SELECT 1 FROM dorm_booking.booking_fee_policies fp
              WHERE fp.organization_id=bed.organization_id AND
              ((fp.occupant_category=:category AND fp.citizenship_category=:citizenship)
               OR (fp.occupant_category='ANY' AND fp.citizenship_category='ANY'))))
          AND NOT EXISTS(SELECT 1 FROM dorm_booking.gpb_active_bed_holds h WHERE h.bed_id=bed.id
            AND daterange(h.check_in,h.check_out,'[)') && daterange(CAST(:start AS date),CAST(:finish AS date),'[)'))
          AND NOT EXISTS(SELECT 1 FROM dorm_booking.bed_periods bp
            WHERE bp.bed_id=bed.id
              AND (bp.status='ACTIVE' OR EXISTS (
                 SELECT 1 FROM dorm_booking.bookings bk WHERE bk.bed_period_id=bp.id
                   AND bk.status IN ('PENDING_ADMIN','CONFIRMED')))
              AND daterange(bp.check_in_date,bp.check_out_date,'[)')
                  && daterange(CAST(:start AS date),CAST(:finish AS date),'[)'))
          )::INTEGER AS free,
         (SELECT count(*) FROM dorm_booking.beds b WHERE b.room_id=r.id AND (CAST(:org AS bigint) IS NULL OR dorm_booking.bed_can_book(:org,b.id,:guest)))::INTEGER AS physical
         FROM dorm_booking.rooms r
         JOIN dorm_booking.floors f ON f.id=r.floor_id AND f.status='ACTIVE'
         LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id
         LEFT JOIN dorm_booking.comfort_categories c ON c.id=r.comfort_category_id
         WHERE r.floor_id=:id AND r.status='ACTIVE'
         AND (CAST(:org AS bigint) IS NULL OR dorm_booking.operator_partner_can_book(:org,r.organization_id) OR EXISTS (SELECT 1 FROM dorm_booking.beds visible WHERE visible.room_id=r.id AND dorm_booking.bed_can_book(:org,visible.id,:guest)))
         ORDER BY r.room_number""",id=floor_id,start=start,finish=finish,
         gender=gender,org=visitor['organization_id'] if visitor and visitor['role'] in ('STUDENT','GUEST') else None,
         guest=bool(visitor and visitor['role']=='GUEST'),category=category,
         citizenship=citizenship,profile_ok=profile_ok)
    return {'floor':floor,'rooms':rs,'check_in':start,'check_out':finish}


@app.get('/api/rooms/{room_id}/plan')
def room_plan(room_id: int, request: Request, db: Session = Depends(db_session),
              check_in: Optional[date] = None, check_out: Optional[date] = None):
    current_user(request, db)
    require_guest_building(request, db, scalar(db,
       'SELECT building_id FROM dorm_booking.rooms WHERE id=:id',id=room_id))
    room = row(db,"""SELECT r.*,c.name AS category_name,f.floor_number,
        bu.name AS building_name,bu.district,bu.address,
        EXISTS (SELECT 1 FROM dorm_booking.organizations o JOIN dorm_booking.partner_applications pa ON pa.host_organization_id=o.id
          WHERE o.id=r.organization_id AND o.organization_type='APARTMENT_OPERATOR' AND pa.organization_type='HOSTEL' AND pa.status='APPROVED' AND pa.host_removed_at IS NULL) AS is_hostel
        FROM dorm_booking.rooms r
        JOIN dorm_booking.floors f ON f.id=r.floor_id
        JOIN dorm_booking.buildings bu ON bu.id=r.building_id
        LEFT JOIN dorm_booking.comfort_categories c ON c.id=r.comfort_category_id WHERE r.id=:id""",id=room_id)
    if not room:
        fail('Комната не найдена',404)
    visitor = context_user(request, db)
    require_transferred_structure(db,visitor,'room',room_id,room['building_id'])
    start, finish, profile_ok = personal_view_period(db, visitor, check_in, check_out,
        host_org_id=partner_host_id(db, visitor, room['building_id']), building_id=room['building_id'])
    booking_profile = (visitor.get('_placement_card') or visitor) if visitor else {}
    gender = visitor.get('gender') if visitor and visitor['role'] in ('STUDENT','GUEST') else None
    category = ('GUEST' if visitor['role']=='GUEST' else booking_profile.get('education_basis')) if gender else None
    citizenship = booking_profile.get('citizenship_category') if gender else None
    beds=rows(db,"""SELECT b.id,b.bed_number,b.status,b.gender_policy,b.gender_policy_declared,
         COALESCE((SELECT json_agg(json_build_object('relative_path',m.relative_path,
                  'original_filename',m.original_filename) ORDER BY m.is_primary DESC,m.sort_order,m.id)
            FROM dorm_booking.media_files m WHERE m.organization_id=b.organization_id
              AND m.bed_id=b.id), '[]'::json) AS photos,
         EXISTS(SELECT 1 FROM dorm_booking.gpb_active_bed_holds h WHERE h.bed_id=b.id
             AND daterange(h.check_in,h.check_out,'[)') && daterange(CAST(:start AS date),CAST(:finish AS date),'[)')) AS checkout_reserved,
         (EXISTS(SELECT 1 FROM dorm_booking.gpb_active_bed_holds h WHERE h.bed_id=b.id
             AND daterange(h.check_in,h.check_out,'[)') && daterange(CAST(:start AS date),CAST(:finish AS date),'[)'))
          OR EXISTS(SELECT 1 FROM dorm_booking.bed_periods bp WHERE bp.bed_id=b.id
             AND (bp.status='ACTIVE' OR EXISTS (
               SELECT 1 FROM dorm_booking.bookings bk WHERE bk.bed_period_id=bp.id
                 AND bk.status IN ('PENDING_ADMIN','CONFIRMED')))
             AND daterange(bp.check_in_date,bp.check_out_date,'[)')
               && daterange(CAST(:start AS date),CAST(:finish AS date),'[)'))) AS occupied,
         dorm_booking.effective_bed_gender_policy(b.id) AS effective_gender_policy,
         (b.status='ACTIVE' AND CAST(:profile_ok AS boolean)
           AND NOT EXISTS(SELECT 1 FROM dorm_booking.gpb_active_bed_holds h WHERE h.bed_id=b.id
             AND daterange(h.check_in,h.check_out,'[)') && daterange(CAST(:start AS date),CAST(:finish AS date),'[)'))
           AND EXISTS(SELECT 1 FROM dorm_booking.rooms ar
             JOIN dorm_booking.floors af ON af.id=ar.floor_id AND af.status='ACTIVE'
             JOIN dorm_booking.buildings bu ON bu.id=ar.building_id AND bu.status='ACTIVE'
             JOIN dorm_booking.organizations o ON o.id=bu.organization_id
             LEFT JOIN dorm_booking.blocks abl ON abl.id=ar.block_id
             WHERE ar.id=b.room_id AND ar.status='ACTIVE'
               AND o.status='ACTIVE' AND o.platform_blocked_at IS NULL
               AND (abl.id IS NULL OR abl.status='ACTIVE')
               AND (CAST(:guest AS boolean)=FALSE OR bu.allow_guests))
           AND (CAST(:gender AS varchar) IS NULL OR dorm_booking.bed_allowed_for_gender(b.id,:gender))
           AND (CAST(:org AS BIGINT) IS NULL OR dorm_booking.bed_can_book(:org,b.id,:guest))
           AND EXISTS(SELECT 1 FROM dorm_booking.bed_tariff_links assigned
              JOIN dorm_booking.tariffs t ON t.id=assigned.tariff_id
              WHERE assigned.bed_id=b.id AND assigned.organization_id=b.organization_id AND t.organization_id=b.organization_id
                AND t.building_id=:building AND t.comfort_category_id=:comfort
                AND t.room_capacity=CAST(:capacity AS smallint) AND t.status='ACTIVE'
                AND (CAST(:category AS varchar) IS NULL OR (t.occupant_category IN (:category,'ANY') AND (CAST(:category AS varchar) <> 'GUEST' OR t.occupant_category='GUEST')))
                AND (CAST(:citizenship AS varchar) IS NULL OR t.citizenship_category IN (:citizenship,'ANY'))
                AND (t.season_id IS NULL OR EXISTS (
                  SELECT 1 FROM dorm_booking.tariff_seasons ts
                  JOIN dorm_booking.tariff_season_months sm ON sm.season_id=ts.id
                  WHERE ts.id=t.season_id AND ts.is_active
                    AND sm.month_number=EXTRACT(MONTH FROM CAST(:start AS date)))))
           AND (CAST(:category AS varchar) IS NULL OR EXISTS (
              SELECT 1 FROM dorm_booking.booking_fee_policies fp WHERE fp.organization_id=b.organization_id
                AND ((fp.occupant_category=:category AND fp.citizenship_category=:citizenship)
                 OR (fp.occupant_category='ANY' AND fp.citizenship_category='ANY'))))) AS eligible
         FROM dorm_booking.beds b WHERE b.room_id=:id AND (CAST(:org AS bigint) IS NULL OR dorm_booking.bed_can_book(:org,b.id,:guest)) ORDER BY b.bed_number""",id=room_id,
         start=start,finish=finish,gender=gender,
         org=visitor['organization_id'] if visitor and visitor['role'] in ('STUDENT','GUEST') else None,
         guest=bool(visitor and visitor['role']=='GUEST'),building=room['building_id'],
         comfort=room['comfort_category_id'],capacity=room['capacity'],
         category=category,citizenship=citizenship,profile_ok=profile_ok)
    photos=rows(db,"""SELECT relative_path,original_filename FROM dorm_booking.media_files
        WHERE organization_id=:org AND room_id=:id ORDER BY is_primary DESC,sort_order,id""",id=room_id,org=room['organization_id'])
    category_photos=rows(db,"""SELECT relative_path,original_filename FROM dorm_booking.media_files
        WHERE organization_id=:org AND comfort_category_id=:category ORDER BY is_primary DESC,sort_order,id""",
        org=room['organization_id'],category=room['comfort_category_id'])
    for image in category_photos:
        image['relative_path']=media_location(image['relative_path'])
    for image in photos:
        image['relative_path']=media_location(image['relative_path'])
    for bed in beds:
        for image in bed.get('photos') or []:
            image['relative_path']=media_location(image['relative_path'])
    amenities=rows(db,"""SELECT a.id,a.name,a.code,av.quantity,a.unit FROM dorm_booking.amenity_values av
        JOIN dorm_booking.amenity_definitions a ON a.id=av.amenity_id
        WHERE av.room_id=:id AND av.is_present AND a.is_active ORDER BY a.name""",id=room_id)
    room['effective_gender_policy']=scalar(db,'SELECT dorm_booking.effective_room_gender_policy(:id)',id=room_id)
    return {'room':room,'beds':beds,'photos':photos,'category_photos':category_photos,'amenities':amenities,
            'check_in':start,'check_out':finish}


def add_calendar_months(value: date, months: int) -> date:
    """Same capped-month calculation as PostgreSQL date + interval 'N months'."""
    month_index = value.year * 12 + (value.month - 1) + months
    year, zero_based_month = divmod(month_index, 12)
    month = zero_based_month + 1
    return date(year, month, min(value.day, calendar.monthrange(year, month)[1]))


def validate_guest_booking_period(db: Session, user: dict, start: date, finish: date,
                                  guest_access_id: Optional[int] = None) -> int:
    """Authoritative guest access check for quote, booking and page availability.

    expires_at is the exclusive end of an access, and checkout must not exceed
    its displayed calendar date. There is deliberately no extra grace day.
    """
    if finish <= start:
        fail('Дата выезда должна быть позже даты заезда', 409)
    access = row(db, """SELECT id FROM dorm_booking.guest_accesses
        WHERE guest_user_id=:uid AND host_organization_id=:org AND status='ACTIVE'
          AND admin_approved_at IS NOT NULL
          AND (CAST(:aid AS BIGINT) IS NULL OR id=:aid)
          AND (starts_at AT TIME ZONE :timezone)::date <= CAST(:start AS date)
          AND (expires_at AT TIME ZONE :timezone)::date >= CAST(:finish AS date)
        ORDER BY expires_at DESC LIMIT 1""",
        uid=user['id'], org=user['organization_id'], aid=guest_access_id,
        timezone=require_env('DEFAULT_TIMEZONE'), start=start, finish=finish)
    if not access:
        fail('Период бронирования выходит за пределы подтверждённого гостевого доступа. '
             'Выберите даты в пределах срока действия разрешения.', 409)
    return access['id']


def booking_period_for_person(
    db: Session,
    user: dict,
    check_in: date,
    guest_check_out: Optional[date],
    *, host_org_id: Optional[int] = None,
    building_id: Optional[int] = None,
) -> tuple[date, str]:
    """Resolve the longest valid stay across the student's active ticket profiles.

    The ticket is selected by the server from profiles that can access the target
    building; students never choose a ticket. Guests continue to specify checkout.
    """
    if user['role'] == 'GUEST':
        if guest_check_out is None:
            fail('Укажите дату выезда гостя')
        finish, selection = guest_check_out, 'FIXED_DATES'
        validate_guest_booking_period(db, user, check_in, finish)
    elif user['role'] == 'STUDENT':
        if not isinstance(db, Session):
            # Preserve direct helper/test-double behavior; authenticated API requests
            # always use a SQLAlchemy Session and take the login-wide path below.
            placement = None
            rules = None
            if user.get('education_basis') == 'BUDGET':
                study_end = _as_date(user.get('study_end_date'))
                if not host_org_id:
                    placement = student_settlement_policy(db,user)
                if not study_end:
                    fixed_assignment = bool(placement and placement.get('enabled') and placement.get('categories')
                        and placement.get('start_date') and placement.get('end_date') and not placement.get('until_study_end'))
                    if not fixed_assignment or budget_study_end_required(db,int(user['organization_id'])):
                        fail('У студента не указана дата окончания обучения. Обратитесь к администратору.',409)
                    finish,selection=placement['end_date'],'FIXED_DATES'
                else:
                    finish,selection=study_end,'STUDY_END'
            elif user.get('education_basis') == 'PAID':
                rules=row(db,"SELECT paid_max_months FROM dorm_booking.booking_rules WHERE organization_id=:org",
                          org=host_org_id or user['organization_id'])
                if not rules: fail('Для организации не настроены правила бронирования',409)
                finish=add_calendar_months(check_in,int(rules['paid_max_months']));selection='FIXED_DATES'
            else:
                fail('Не указана основа обучения студента',409)
            if not host_org_id:
                placement=placement if placement is not None else student_settlement_policy(db,user,rules=rules)
                if placement.get('enabled'):
                    if not placement.get('categories') or not placement.get('start_date') or not placement.get('end_date'):
                        fail('Доступные общежития и период поселения для студента ещё не назначены. Обратитесь к администратору организации.',409)
                    if check_in < placement['start_date']:
                        fail('Дата заезда раньше назначенной даты начала поселения.',409)
                    previous_finish=finish;finish=min(finish,placement['end_date'])
                    if placement.get('until_study_end') and finish==placement['end_date']: selection='STUDY_END'
                    elif finish<previous_finish: selection='FIXED_DATES'
        else:
            candidates = student_login_booking_candidates(
                db, user, check_in, host_org_id=host_org_id, building_id=building_id)
            if not candidates:
                fail('Ни один из активных студенческих билетов не даёт права на бронирование этого общежития на выбранный период.', 409)
            chosen = max(candidates, key=lambda item: (item['finish'], -int(item['card'].get('id') or 0)))
            finish, selection = chosen['finish'], chosen['selection']
    else:
        fail('Оформление бронирования недоступно для этой роли', 403)

    if finish <= check_in:
        fail('Техническая дата завершения проживания должна быть позже даты прибытия', 409)
    return finish, selection


ARRIVAL_TIMES = tuple(f'{m//60:02d}:{m%60:02d}' for m in range(9*60,18*60+1,30))
DEFAULT_ARRIVAL_SCHEDULE = {str(day):{'working':day<5,'start':'09:00','end':'18:00'} for day in range(7)}


def arrival_minute(value):
    if not isinstance(value,str) or not re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]',value):
        raise ValueError('Неверный формат времени. Используйте ЧЧ:ММ.')
    return int(value[:2])*60+int(value[3:])


def validate_arrival_schedule(schedule, minutes):
    if isinstance(minutes,bool) or not isinstance(minutes,int) or not 1<=minutes<=180:
        raise ValueError('Среднее время приёма заявки: от 1 до 180 минут.')
    if not isinstance(schedule,dict) or set(schedule)!=set(DEFAULT_ARRIVAL_SCHEDULE):
        raise ValueError('Укажите график на все семь дней недели.')
    normalized={}
    for day in range(7):
        value=schedule[str(day)]
        if not isinstance(value,dict) or type(value.get('working')) is not bool:
            raise ValueError('Укажите рабочие и выходные дни.')
        if value['working']:
            start,end=arrival_minute(value.get('start')),arrival_minute(value.get('end'))
            if end-start<minutes:
                raise ValueError('Время окончания должно быть позже начала; интервал должен помещаться в рабочий день.')
            normalized[str(day)]={'working':True,'start':value['start'],'end':value['end']}
        else:
            normalized[str(day)]={'working':False,'start':'09:00','end':'18:00'}
    if not any(value['working'] for value in normalized.values()):
        raise ValueError('Укажите хотя бы один рабочий день.')
    return normalized


def arrival_times_for_day(org, day):
    if not org.get('arrival_schedule_enabled'):
        return ARRIVAL_TIMES,30
    minutes=org['arrival_slot_minutes']
    schedule=validate_arrival_schedule(org['arrival_schedule'],minutes)
    value=schedule[str(day.weekday())]
    if not value['working']: return (),minutes
    start,end=arrival_minute(value['start']),arrival_minute(value['end'])
    return tuple(f'{m//60:02d}:{m%60:02d}' for m in range(start,end-minutes+1,minutes)),minutes


def arrival_organization(db, building_id):
    info=row(db,"""SELECT o.id, o.timezone,br.start_min_days,br.start_max_days,
        br.arrival_schedule_enabled,br.arrival_schedule,br.arrival_slot_minutes
        FROM dorm_booking.buildings b JOIN dorm_booking.organizations o ON o.id=b.organization_id
        LEFT JOIN dorm_booking.booking_rules br ON br.organization_id=o.id WHERE b.id=:id""",id=building_id)
    if not info: fail('Общежитие не найдено',404)
    return info


def validate_arrival_day(db,org,day):
    if org.get('start_min_days') is None or org.get('start_max_days') is None:
        fail('Правила бронирования ещё не настроены',409)
    earliest,latest=booking_start_window(clock_date(db),org)
    if not earliest<=day<=latest:
        fail(f'Дата заселения должна быть в диапазоне {earliest.isoformat()} — {latest.isoformat()}.',422)
    return earliest,latest


def arrival_slot_timestamp(day, value, zone, allowed=None):
    if value not in (ARRIVAL_TIMES if allowed is None else allowed):
        fail('Выберите время прибытия из доступных интервалов отдела поселения.',422)
    return datetime.combine(day, datetime_time.fromisoformat(value), tzinfo=ZoneInfo(zone))


def arrival_slots(db, org, day):
    earliest,latest=validate_arrival_day(db,org,day)
    zone=ZoneInfo(org['timezone'])
    start=datetime.combine(day,datetime_time.min,tzinfo=zone)
    end=datetime.combine(day+timedelta(days=1),datetime_time.min,tzinfo=zone)
    now=scalar(db,'SELECT clock_timestamp()')
    times,minutes=arrival_times_for_day(org,day)
    taken=rows(db,"""SELECT planned_arrival_at,arrival_duration_minutes
        FROM dorm_booking.bookings WHERE organization_id=:org AND status IN ('PENDING_ADMIN','CONFIRMED')
        AND planned_arrival_at<:end AND planned_arrival_at+arrival_duration_minutes*interval '1 minute'>:start""",
        org=org['id'],start=start,end=end)
    slots=[]
    for value in times:
        stamp=arrival_slot_timestamp(day,value,org['timezone'],times)
        occupied=any(item['planned_arrival_at']<stamp+timedelta(minutes=minutes)
                     and item['planned_arrival_at']+timedelta(minutes=item['arrival_duration_minutes'])>stamp for item in taken)
        state='PAST' if stamp<=now else 'TAKEN' if occupied else 'AVAILABLE'
        slots.append({'time':value,'status':state,'starts_at':stamp})
    return {'timezone':org['timezone'],'server_now':now,'slots':slots,'slot_minutes':minutes,
            'min_arrival_date':earliest,'max_arrival_date':latest,'closed_day':not times}


def reserve_arrival_slot(db, org, day, value):
    validate_arrival_day(db,org,day)
    times,minutes=arrival_times_for_day(org,day)
    stamp=arrival_slot_timestamp(day,value,org['timezone'],times)
    # One organization/day lock serializes overlapping slots even after a change
    # of step from 30 to 15 minutes. A group shares one appointment.
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:scope),hashtext(:slot))"),
        {'scope':f'arrival:{org["id"]}','slot':day.isoformat()})
    if stamp<=scalar(db,'SELECT clock_timestamp()'):
        fail('Выбранное время прибытия уже прошло. Выберите другое время.',409)
    if scalar(db,"""SELECT EXISTS(SELECT 1 FROM dorm_booking.bookings
        WHERE organization_id=:org AND status IN ('PENDING_ADMIN','CONFIRMED')
        AND planned_arrival_at<:end
        AND planned_arrival_at+arrival_duration_minutes*interval '1 minute'>:stamp)""",
        org=org['id'],stamp=stamp,end=stamp+timedelta(minutes=minutes)):
        fail('Это время прибытия уже занято. Выберите другое время.',409)
    return stamp


@app.get('/api/booking-arrival-slots')
def booking_arrival_slots(mode:str,offer_id:int,check_in:date,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'STUDENT','GUEST')
    building_id=require_guest_offer(db,u,mode,offer_id)
    return arrival_slots(db,arrival_organization(db,building_id),check_in)


class BookingIn(BaseModel):
    student_card_id: Optional[int] = Field(default=None, gt=0)
    mode: str
    offer_id: int
    check_in: date
    check_out: Optional[date] = None  # Guests only; ignored for students
    until_study_end: bool = False  # Kept for compatibility with existing clients
    guest_access_id: Optional[int] = None
    arrival_time: Optional[str] = None


@app.post('/api/bookings')
def book(body: BookingIn, background_tasks: BackgroundTasks, db: Session=Depends(db_session),u:dict=Depends(current_user)):
    if GPB.enabled:
        fail('Для оформления заявки перейдите к оплате через Газпромбанк.',409)
    return _create_booking(body,background_tasks,db,u)


def _create_booking(body, background_tasks, db, u, *, commit=True, expected_minor=None, expected_host=None):
    roles(u,'STUDENT','GUEST')
    verify_catalog_student_card(u, getattr(body, 'student_card_id', None))
    require_student_booking_permission(db, u, lock=True)
    if body.mode not in ('EXACT_BED','QUOTA'):
        fail('Неверный способ бронирования')
    if u['role'] == 'STUDENT' and scalar(db, """SELECT EXISTS(
        SELECT 1 FROM dorm_booking.bookings bk JOIN dorm_booking.users owner ON owner.id=bk.person_user_id
        WHERE owner.organization_id=:org AND lower(owner.login)=lower(:login) AND owner.role='STUDENT'
          AND bk.status IN ('PENDING_ADMIN','CONFIRMED') AND bk.actual_check_in_at IS NULL)""",
        org=u['organization_id'], login=u['login']):
        fail('У этого логина уже есть действующая бронь без заселения. Сначала отмените её или заселитесь.', 409)
    booking_building_id = require_guest_offer(db, u, body.mode, body.offer_id)
    host_org_id = partner_host_id(db, u, booking_building_id)
    booking_user_id = u['id']
    if u['role'] == 'STUDENT':
        booking_user, finish, selection, _tariff_id, _offer = student_offer_booking_context(
            db, u, body.mode, body.offer_id, booking_building_id, body.check_in, host_org_id=host_org_id)
        booking_user_id = booking_user['id']
    else:
        finish, selection = booking_period_for_person(db, u, body.check_in, body.check_out,
                                                       host_org_id=host_org_id)
    guest_id = None
    if u['role'] == 'GUEST':
        guest_id = validate_guest_booking_period(db, u, body.check_in, finish, body.guest_access_id)
    if body.mode == 'EXACT_BED' and not scalar(db,
            'SELECT dorm_booking.bed_allowed_for_gender(:bed,:gender)',
            bed=body.offer_id, gender=u.get('gender')):
        fail('Это койко-место не предназначено для вашего пола', 409)
    func='submit_exact_booking' if body.mode=='EXACT_BED' else 'submit_quota_booking'
    bed_id = int(body.offer_id) if body.mode == 'EXACT_BED' else None
    pool_id = int(body.offer_id) if body.mode == 'QUOTA' else None
    booking_org_id = scalar(db,
        'SELECT organization_id FROM dorm_booking.beds WHERE id=:id' if bed_id else
        'SELECT organization_id FROM dorm_booking.quota_pools WHERE id=:id',
        id=body.offer_id)
    if not booking_org_id:
        fail('Объект бронирования не найден',404)
    if expected_host is not None and booking_org_id!=expected_host:
        fail('Организация предоставления места изменилась. Требуется новая оплата.',409)
    arrival_org=arrival_organization(db,booking_building_id)
    planned_arrival=reserve_arrival_slot(db,arrival_org,body.check_in,body.arrival_time)
    arrival_duration=arrival_times_for_day(arrival_org,body.check_in)[1]
    previous_bed_status = None
    if bed_id:
        before = _onec_bed_registry_row(db, int(booking_org_id), bed_id)
        previous_bed_status = before.get('occupancy_status') if before else None
    auto_confirm = bool(u.get('role') == 'STUDENT' and
                        student_dormitory_assignment_required(db, int(u['organization_id'])))
    try:
        if pool_id:
            preferred=scalar(db,"""SELECT checkout_quota FROM dorm_booking.gpb_payment_orders
                WHERE id=NULLIF(current_setting('dorm_booking.gpb_checkout_order',true),'')
                  AND state='AWAITING' AND bank_token IS NOT NULL AND booking_id IS NULL AND bundle_id IS NULL""")
            gpb_lock_checkout_quota(db,pool_id,body.check_in,finish,u.get('gender'),preferred)
        bid=scalar(db,f"SELECT dorm_booking.{func}(:offer,:user,:start,:finish,:selection,:guest)",
                   offer=body.offer_id,user=booking_user_id,start=body.check_in,finish=finish,
                   selection=selection,guest=guest_id)
        if expected_minor is not None:
            actual=scalar(db,'SELECT booking_amount FROM dorm_booking.bookings WHERE id=:id',id=bid)
            if actual is None or minor_units(actual)!=expected_minor:
                fail('Стоимость бронирования изменилась. Требуется новая оплата.',409)
        db.execute(text('UPDATE dorm_booking.bookings SET planned_arrival_at=:stamp,arrival_duration_minutes=:minutes WHERE id=:id'),{'stamp':planned_arrival,'minutes':arrival_duration,'id':bid})
        if auto_confirm:
            db.execute(text("""UPDATE dorm_booking.bookings
                SET status='CONFIRMED',auto_confirmed=true,admin_confirmed_at=now(),admin_confirmed_by=NULL
                WHERE id=:id AND status='PENDING_ADMIN'"""), {'id': bid})
        log(db,u,'BOOKING_CREATED','bookings',bid,
            'Бронирование подтверждено автоматически' if auto_confirm else f'Заявка {body.mode}',
            {'check_in':str(body.check_in),'check_out':str(finish),'auto_confirmed':auto_confirm,'planned_arrival_at':planned_arrival.isoformat()})
        application_number=scalar(db,'SELECT application_number FROM dorm_booking.bookings WHERE id=:id',id=bid)
        after = _onec_bed_registry_row(db, int(booking_org_id), bed_id) if bed_id else None
        event = {
            'event_id': str(uuid.uuid4()), 'organization_id': int(booking_org_id),
            'source_method': 'POST', 'source_path': '/api/bookings', 'source_status_code': 200,
            'event_type': 'BOOKING_CREATED', 'booking_id': int(bid), 'booking_mode': body.mode,
            'bed_id': bed_id, 'pool_id': pool_id,
            'previous_occupancy_status': previous_bed_status or ('SLOT_FREE' if pool_id else None),
            'occupancy_status': (after.get('occupancy_status') if after else ('SLOT_RESERVED' if pool_id else None)),
            'check_in_date': body.check_in.isoformat(), 'check_out_date': finish.isoformat(),
            'summary': (f'Пользователь создал заявку №{application_number or bid}' + (f' · место {bed_id}' if bed_id else f' · пул {pool_id}') + f' · {body.check_in.isoformat()} {body.arrival_time} — {finish.isoformat()}'),
        }
        _store_onec_system_event(db, event)
        if commit:
            db.commit()
            _schedule_onec_system_event(background_tasks, event)
        return {'id':bid,'application_number':application_number,'status':'CONFIRMED' if auto_confirm else 'PENDING_ADMIN',
                'auto_confirmed':auto_confirm,
                'message':'Бронирование подтверждено автоматически' if auto_confirm else 'Заявка отправлена администратору'}
    except SQLAlchemyError as e:
        if commit: db.rollback()
        elif not gpb_is_business_db_error(e): raise
        raise wrap_db_error(e)


# Multi-place bookings use the existing exact-bed pricing and occupancy functions.
class BundleParticipantIn(BaseModel):
    login: str = Field(min_length=1, max_length=160)
    student_ticket_number: Optional[str] = Field(default=None, max_length=160)  # legacy clients only
    bed_id: int = Field(gt=0)


class BookingBundleIn(BaseModel):
    kind: Literal['GROUP', 'HOSTEL_MULTI']
    offer_id: int = Field(gt=0)
    check_in: date
    participants: list[BundleParticipantIn] = Field(default_factory=list, max_length=49)
    roommate_invitation_id: Optional[int] = Field(default=None, gt=0)
    joint_invitation_ids: list[int] = Field(default_factory=list, max_length=49)
    extra_bed_ids: list[int] = Field(default_factory=list, max_length=31)
    whole_room: bool = False
    arrival_time: Optional[str] = None


def bundle_room(db, u, bed_id):
    building_id = require_guest_offer(db, u, 'EXACT_BED', bed_id)
    info = row(db, """SELECT b.room_id,r.room_number,r.building_id,b.organization_id AS host_org_id,
        bu.name AS building_name, r.capacity,
        (o.organization_type='APARTMENT_OPERATOR' AND EXISTS (SELECT 1 FROM dorm_booking.partner_applications pa
           WHERE pa.host_organization_id=o.id AND pa.organization_type='HOSTEL' AND pa.status='APPROVED'
             AND pa.host_removed_at IS NULL)) AS is_hostel
      FROM dorm_booking.beds b JOIN dorm_booking.rooms r ON r.id=b.room_id
      JOIN dorm_booking.buildings bu ON bu.id=r.building_id
      JOIN dorm_booking.organizations o ON o.id=b.organization_id
      WHERE b.id=:bed AND b.status='ACTIVE'""", bed=bed_id)
    if not info or info['building_id'] != building_id:
        fail('Место недоступно',409)
    return info


@app.get('/api/booking-bundles/options/{bed_id}')
def booking_bundle_options(bed_id:int, db:Session=Depends(db_session), u:dict=Depends(current_user)):
    roles(u,'STUDENT')
    info=bundle_room(db,u,bed_id)
    beds=rows(db,"""SELECT b.id,b.bed_number,b.status FROM dorm_booking.beds b
        WHERE b.room_id=:room AND b.status<>'ARCHIVED' AND dorm_booking.bed_can_book(:org,b.id,false)
        ORDER BY b.bed_number,b.id""",room=info['room_id'],org=u['organization_id'])
    total=scalar(db,"SELECT count(*) FROM dorm_booking.beds WHERE room_id=:room AND status<>'ARCHIVED'",room=info['room_id'])
    return {**info,'beds':beds,'whole_room_available':bool(len(beds)==total==info['capacity'] and all(b['status']=='ACTIVE' for b in beds))}


def bundle_plan(body, u):
    """Validate the request shape before accessing any other student's profile."""
    if body.kind=='GROUP':
        if not body.participants or body.extra_bed_ids or body.whole_room:
            fail('Добавьте участников групповой заявки',422)
        entries=[(u['login'],None,body.offer_id)]+[(p.login.strip(),p.student_ticket_number.strip() if p.student_ticket_number else None,p.bed_id) for p in body.participants]
        if len({x[0].lower() for x in entries})!=len(entries) or any(not x[0] or x[1]=='' for x in entries):
            fail('Участники должны иметь разные логины',422)
    else:
        if not body.extra_bed_ids or body.participants:
            fail('Выберите дополнительные койко-места',422)
        entries=[(u['login'],None,b) for b in [body.offer_id,*body.extra_bed_ids]]
    if any(x[2]<=0 for x in entries) or len({x[2] for x in entries})!=len(entries):
        fail('Выберите разные койко-места',422)
    return entries


def bundle_student(db, u, login, ticket):
    if login.strip().lower() == u['login'].lower():
        return dict(u)
    person=row(db,"""SELECT * FROM dorm_booking.users WHERE organization_id=:org AND role='STUDENT'
       AND lower(login)=lower(:login)
       AND deleted_at IS NULL AND status='ACTIVE' ORDER BY id LIMIT 1""",
       org=u['organization_id'],login=login)
    # Accept a numeric student login shorthand only if no exact login exists.
    # The canonical database login is used for duplicate checks and locks.
    if not person and re.fullmatch(r'[0-9]+', login):
        person=row(db,"""SELECT * FROM dorm_booking.users WHERE organization_id=:org AND role='STUDENT'
           AND lower(login)=lower(:login) AND deleted_at IS NULL AND status='ACTIVE' ORDER BY id LIMIT 1""",
           org=u['organization_id'],login='st'+login)
    if not person:
        fail('Данное место недоступно для указанного пользователя',409)
    return person


def bundle_check_active(db, person):
    require_student_booking_permission(db,person,lock=True)
    if scalar(db,"""SELECT EXISTS(SELECT 1 FROM dorm_booking.bookings bk JOIN dorm_booking.users p ON p.id=bk.person_user_id
       WHERE p.organization_id=:org AND lower(p.login)=lower(:login) AND p.role='STUDENT'
       AND bk.status IN ('PENDING_ADMIN','CONFIRMED') AND bk.actual_check_in_at IS NULL)""",org=person['organization_id'],login=person['login']):
        fail('Данное место недоступно для указанного пользователя',409)


def bundle_bed_context(db, person, bed_id, room, check_in):
    building=require_guest_offer(db,person,'EXACT_BED',bed_id)
    if building!=room['building_id'] or not scalar(db,"SELECT 1 FROM dorm_booking.beds WHERE id=:bed AND room_id=:room AND status='ACTIVE'",bed=bed_id,room=room['room_id']):
        fail('Место недоступно',409)
    return student_offer_booking_context(db,person,'EXACT_BED',bed_id,building,check_in,
        host_org_id=partner_host_id(db,person,building))


def bundle_reserve(db, body, u, *, preview, validate_arrival=False, checkout_beds=None):
    entries=bundle_plan(body,u)
    consented={}
    if body.kind=='GROUP':
        peers=catalog_consent_peers(db,u,body.roommate_invitation_id,body.joint_invitation_ids,lock=True)
        consented={p['login'].lower():p for p in peers}
        if not consented or set(consented)!={x[0].lower() for x in entries[1:]}:
            fail('Нет действующего согласия всех участников',403)
    room=bundle_room(db,u,body.offer_id)
    if body.kind=='HOSTEL_MULTI' and not room['is_hostel']:
        fail('Несколько мест для одного студента доступны только в хостелах',403)
    if len(entries)>int(room['capacity']):
        fail('Количество мест превышает вместимость комнаты',422)
    # Only the canonical logins returned by the authorized consent lookup are used.
    resolved_people={}
    if body.kind=='GROUP':
        for idx,(login,ticket,bed) in enumerate(entries):
            try:
                person=dict(u) if idx==0 else consented.get(login.lower())
                if not person: fail('Нет действующего согласия всех участников',403)
            except HTTPException:
                continue
            if person.get('gender') not in ('MALE','FEMALE') or person.get('gender') != u.get('gender'):
                fail('Совместное бронирование доступно только студентам одного пола',409)
            resolved_people[idx]=person
            entries[idx]=(person['login'],ticket,bed)
        if len({x[0].lower() for x in entries})!=len(entries):
            fail('Участники должны иметь разные логины',422)
    # Match the ordinary single-booking advisory lock; acquire every login first in stable order.
    for login in sorted({x[0].lower() for x in entries}):
        db.execute(text('SELECT pg_advisory_xact_lock(hashtext(:org),hashtext(:login))'),{'org':str(u['organization_id']),'login':login})
    arrival_org=arrival_organization(db,room['building_id'])
    planned_arrival=None if preview and not validate_arrival else reserve_arrival_slot(db,arrival_org,body.check_in,body.arrival_time)
    arrival_duration=arrival_times_for_day(arrival_org,body.check_in)[1]
    # Lock exact physical beds in a stable order; existing exclusion constraints protect dates.
    if body.whole_room:
        physical=rows(db,"SELECT id FROM dorm_booking.beds WHERE room_id=:room AND status<>'ARCHIVED' ORDER BY id FOR UPDATE",room=room['room_id'])
        if {b['id'] for b in physical}!={x[2] for x in entries} or len(physical)!=room['capacity']:
            fail('Для бронирования всей комнаты необходимо выбрать все её места',409)
    else:
        rows(db,"SELECT id FROM dorm_booking.beds WHERE id=ANY(:ids) AND room_id=:room ORDER BY id FOR UPDATE",ids=[x[2] for x in entries],room=room['room_id'])
    checks=[]
    checkout_lines=[]
    booking_fee_lines=[]
    total_amount=0
    root=db.begin_nested()
    try:
        gid=scalar(db,"""INSERT INTO dorm_booking.booking_bundles(kind,initiator_id,home_org_id,host_org_id,room_id,check_in,expected_count)
          VALUES(:kind,:uid,:home,:host,:room,:start,:n) RETURNING id""",
          kind=body.kind,uid=u['id'],home=u['organization_id'],host=room['host_org_id'],room=room['room_id'],start=body.check_in,n=len(entries))
        multi_person=None
        # All beds for one student must use the same compatible ticket and period.
        multi_contexts={}
        if body.kind=='HOSTEL_MULTI':
            try:
                multi_person=dict(u)
                bundle_check_active(db,multi_person)
                building=room['building_id']; host=partner_host_id(db,multi_person,building)
                for candidate in student_login_booking_candidates(db,multi_person,body.check_in,host_org_id=host,building_id=building):
                    card=candidate['card']; candidate_contexts={}
                    for _,_,bed in entries:
                        if require_guest_offer(db,multi_person,'EXACT_BED',bed)!=building: break
                        offer=row(db,"""SELECT b.organization_id,r.building_id,r.comfort_category_id,r.capacity FROM dorm_booking.beds b
                           JOIN dorm_booking.rooms r ON r.id=b.room_id WHERE b.id=:bed AND b.room_id=:room AND b.status='ACTIVE'""",bed=bed,room=room['room_id'])
                        if not offer: break
                        tariff=scalar(db,"""SELECT dorm_booking.assigned_tariff_id('EXACT_BED',:bed,:org,:building,:comfort,CAST(:capacity AS smallint),:occupant,:citizenship,:start)""",
                            bed=bed,org=offer['organization_id'],building=building,comfort=offer['comfort_category_id'],capacity=offer['capacity'],occupant=card['education_basis'],citizenship=card['citizenship_category'],start=body.check_in)
                        if not tariff: break
                        candidate_contexts[bed]=(card,candidate['finish'],candidate['selection'])
                    if len(candidate_contexts)==len(entries):
                        multi_contexts=candidate_contexts;break
            except HTTPException:
                multi_contexts={}
        for idx,(login,ticket,bed) in enumerate(entries):
            reason = 'Не выполнены условия допуска к бронированию для указанного логина.'
            try:
                with db.begin_nested():
                    if body.kind=='HOSTEL_MULTI':
                        if bed not in multi_contexts: fail('Нет общего подходящего тарифа или периода проживания для всех выбранных мест.',409)
                        card,finish,selection=multi_contexts[bed]
                    else:
                        person=resolved_people.get(idx)
                        if not person: fail('Данное место недоступно для указанного пользователя',409)
                        bundle_check_active(db,person)
                        reason = 'Нет совместимого разрешения, тарифа или периода проживания для этого места.'
                        card,finish,selection,_,_=bundle_bed_context(db,person,bed,room,body.check_in)
                    if card.get('gender') != u.get('gender') or card.get('gender') not in ('MALE','FEMALE'):
                        fail('Совместное бронирование доступно только студентам одного пола',409)
                    reason = 'Место не прошло окончательную проверку доступности на выбранный период.'
                    bid=scalar(db,"SELECT dorm_booking.submit_bundle_bed(:bed,:uid,:start,:finish,:selection,NULL,:bundle)",
                        bed=bed,uid=card['id'],start=body.check_in,finish=finish,selection=selection,bundle=gid)
                    if planned_arrival is not None:
                        db.execute(text('UPDATE dorm_booking.bookings SET planned_arrival_at=:stamp,arrival_duration_minutes=:minutes WHERE id=:id'),{'stamp':planned_arrival,'minutes':arrival_duration,'id':bid})
                    amount=scalar(db,'SELECT booking_amount FROM dorm_booking.bookings WHERE id=:id',id=bid)
                    total_amount+=amount or 0
                    checkout_lines.append({'bed_id':int(bed),'check_in':body.check_in.isoformat(),'check_out':finish.isoformat()})
                    if body.kind=='GROUP':
                        booking_fee_lines.append({'login':login,'bed_id':bed,'amount':amount or 0})
                    checks.append({'index':idx,'bed_id':bed,'available':True,**({'booking_amount':amount,'check_out':finish} if body.kind=='HOSTEL_MULTI' or idx==0 else {})})
            except (HTTPException,SQLAlchemyError) as exc:
                if GPB.enabled and not preview and isinstance(exc,SQLAlchemyError) and not gpb_is_business_db_error(exc):
                    raise
                # Expose only offer-level diagnostic messages; never disclose another student's profile or raw SQL.
                diagnostic=getattr(getattr(exc,'orig',None),'diag',None)
                detail=str(exc.detail if isinstance(exc,HTTPException) else (getattr(diagnostic,'message_primary',None) or getattr(exc,'orig',exc))).split('\n',1)[0]
                if getattr(diagnostic,'constraint_name',None)=='ck_users_settlement_period':
                    detail='Не обновлено ограничение периода поселения в БД (миграция v8.24).'
                safe_reasons={'Место не опубликовано','Это койко-место уже забронировано на выбранные даты','Нет комиссии бронирования','Место недоступно','Койко-место недоступно вашей организации','Предложение недоступно вашей организации','Для этого койко-места не назначен подходящий активный тариф','Для выбранного варианта не найден подходящий тариф', 'Не совпадает срок до конца обучения', 'Не совпадает назначенный срок до окончания обучения', 'Период проживания не входит в назначенный период поселения', 'Место или структура размещения неактивны', 'Место недоступно вашей организации', 'Бронирование у партнёра временно недоступно', 'Нет общего подходящего тарифа или периода проживания для всех выбранных мест.', 'Не обновлено ограничение периода поселения в БД (миграция v8.24).', 'Данное место недоступно для указанного пользователя'}
                if detail in safe_reasons: reason=detail
                checks.append({'index':idx,'bed_id':bed,'available':False,
                    **({'reason': reason if body.kind=='HOSTEL_MULTI' or idx==0 else 'Данное место недоступно для указанного пользователя'} if preview else {})})
        ready=all(x['available'] for x in checks)
        bundle_status=None
        if ready:
            try:
                with db.begin_nested():
                    # The accepted invitation was checked and locked before any participant lookup.
                    # No second consent is requested for this new application.
                    db.execute(text("UPDATE dorm_booking.bookings SET bundle_reply='ACCEPTED' WHERE bundle_id=:id AND bundle_reply='WAITING'"),{'id':gid})
                    if not scalar(db,'SELECT dorm_booking.confirm_booking_bundle(:id)',id=gid): fail('Не удалось оформить заявку',409)
                    bundle_status=scalar(db,'SELECT status FROM dorm_booking.booking_bundles WHERE id=:id',id=gid)
            except (HTTPException,SQLAlchemyError) as exc:
                if GPB.enabled and not preview and isinstance(exc,SQLAlchemyError) and not gpb_is_business_db_error(exc):
                    raise
                ready=False
                checks=[{'index':x['index'],'bed_id':x['bed_id'],'available':False} for x in checks]
        # Expose only the price of each selected bed, not the participant's
        # ticket, personal data or individual booking fee. Read snapshots from
        # the same transaction that calculated the existing total.
        tariff_lines=rows(db,"""SELECT bp.bed_id,b.bed_number,
            bk.tariff_amount_snapshot AS amount,bk.tariff_unit_snapshot AS tariff_unit,
            bk.booking_offset_amount
            FROM dorm_booking.bookings bk
            JOIN dorm_booking.bed_periods bp ON bp.id=bk.bed_period_id
            JOIN dorm_booking.beds b ON b.id=bp.bed_id
            WHERE bk.bundle_id=:bundle ORDER BY bp.bed_id""",bundle=gid) if ready and preview else []
        result={'ready':ready,'participants':checks,'booking_amount':total_amount if ready else None,'participant_count':len(entries),'status':bundle_status if ready else None,
                'booking_organization_id':room['host_org_id'],'cancellation_hours':booking_cancel_hours(db,room['host_org_id'])}
        if ready and preview:
            result['tariff_lines']=[{k:v for k,v in line.items() if k!='booking_offset_amount'} for line in tariff_lines]
            credit=row(db,"""SELECT max(booking_offset_percent) AS booking_offset_percent,
                sum(booking_offset_amount) AS booking_offset_amount FROM dorm_booking.bookings WHERE bundle_id=:id""",id=gid) or {}
            result.update(credit)
            if body.kind=='GROUP':
                result['booking_fee_lines']=booking_fee_lines
                offset_by_bed={line['bed_id']:line.get('booking_offset_amount') for line in tariff_lines}
                result['booking_offset_lines']=[{'login':line['login'],'bed_id':line['bed_id'],
                    'amount':offset_by_bed[line['bed_id']]} for line in booking_fee_lines
                    if offset_by_bed.get(line['bed_id']) is not None]
        if ready and checkout_beds is not None:
            checkout_beds.extend(checkout_lines)
        if preview or not ready:
            root.rollback()
            return result
        root.commit()
        log(db,u,'BOOKING_BUNDLE_CREATED','booking_bundles',gid,body.kind,{'count':len(entries)})
        return {**result,'id':gid}
    except Exception:
        if root.is_active: root.rollback()
        raise


def bundle_event_snapshot(db, bundle_id):
    if not ONEC_CONNECTOR_ORGANIZATION_ID and not ONEC_EVENT_RECEIVER_TOKEN:
        return []
    items=rows(db,"""SELECT bk.id,bk.application_number,bk.organization_id,bk.status,bp.bed_id,bp.check_in_date,bp.check_out_date,
          to_char(bk.planned_arrival_at AT TIME ZONE o.timezone,'HH24:MI') AS planned_arrival_time
        FROM dorm_booking.bookings bk JOIN dorm_booking.bed_periods bp ON bp.id=bk.bed_period_id
        JOIN dorm_booking.organizations o ON o.id=bk.organization_id
        WHERE bk.bundle_id=:id ORDER BY bk.id""",id=bundle_id)
    for item in items:
        item['occupancy_status']=(_onec_bed_registry_row(db,item['organization_id'],item['bed_id']) or {}).get('occupancy_status')
    return items


def bundle_events(db,bundle_id,before,source_path,*,admin_cancel=False):
    previous={item['id']:item for item in before}; events=[]
    for item in bundle_event_snapshot(db,bundle_id):
        old=previous.get(item['id'])
        if old and old['status']==item['status']: continue
        event_type=('BOOKING_CREATED' if old is None else 'BOOKING_CONFIRMED' if item['status']=='CONFIRMED' else
                    'BOOKING_NO_SHOW' if item['status']=='NO_SHOW' else 'BOOKING_ADMIN_CANCELLED' if admin_cancel else 'BOOKING_CANCELLED')
        event={'event_id':str(uuid.uuid4()),'organization_id':int(item['organization_id']),'source_method':'POST',
               'source_path':source_path,'source_status_code':200,'event_type':event_type,'booking_id':int(item['id']),
               'booking_mode':'EXACT_BED','bundle_id':int(bundle_id),'bed_id':int(item['bed_id']),'pool_id':None,
               'previous_occupancy_status':old['occupancy_status'] if old else 'FREE','occupancy_status':item['occupancy_status'],
               'check_in_date':str(item['check_in_date'])[:10],'check_out_date':str(item['check_out_date'])[:10],
               'summary':f'Общая заявка №{item.get("application_number") or bundle_id}: место {item["bed_id"]} · {event_type}' + (f' · прибытие {item["planned_arrival_time"]}' if item.get('planned_arrival_time') else '')}
        _store_onec_system_event(db,event);events.append(event)
    return events


@app.post('/api/booking-bundles/check')
def check_booking_bundle(body:BookingBundleIn,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'STUDENT')
    result=bundle_reserve(db,body,u,preview=True)
    db.rollback()
    return result


@app.post('/api/booking-bundles')
def create_booking_bundle(body:BookingBundleIn,background_tasks:BackgroundTasks,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'STUDENT')
    if GPB.enabled:
        fail('Для оформления общей заявки перейдите к оплате через Газпромбанк.',409)
    try:
        result=bundle_reserve(db,body,u,preview=False)
        if not result['ready']:
            db.rollback()
            return result
        events=bundle_events(db,result['id'],[],'/api/booking-bundles')
        db.commit()
        for event in events: _schedule_onec_system_event(background_tasks,event)
        return result
    except SQLAlchemyError as e:
        db.rollback()
        raise wrap_db_error(e)


def expire_booking_bundles(db):
    # Each closure shares the same transactional event outbox as ordinary booking actions.
    events=[]
    for g in rows(db,"SELECT id FROM dorm_booking.booking_bundles WHERE status='WAITING' AND expires_at<=clock_timestamp() ORDER BY id FOR UPDATE SKIP LOCKED LIMIT 200"):
        before=bundle_event_snapshot(db,g['id'])
        if scalar(db,"SELECT dorm_booking.close_booking_bundle(:id,'EXPIRED')",id=g['id']):
            events.extend(bundle_events(db,g['id'],before,'/system/booking-bundles/expire'))
    return events


def gpb_student_cancel_policy(payment, *, planned_arrival, consumed, active, initiator=True):
    """Expose distinct deadlines; server/DB remain authoritative."""
    now=payment['server_now']
    due=payment.get('capture_due_at')
    state=payment['state']
    allowed=bool(active and initiator and not consumed and planned_arrival and now<planned_arrival
                 and (state in ('CAPTURE_PENDING','CAPTURED') or (state=='HELD' and due)))
    refund=bool(allowed and state=='HELD' and due and now<due)
    return {'payment_cancel_allowed':allowed,'payment_refund_allowed':refund,
            'booking_cancel_until':planned_arrival,
            'payment_refund_until':min(due,planned_arrival) if due and planned_arrival else None,
            'payment_hold_countdown':bool(active and initiator and not consumed and state=='HELD' and due),
            'self_cancel_until':due,'self_cancel_server_now':now}


def gpb_student_cancel_intent(db,payment,planned_arrival,consumed,active,refund_expected=None):
    policy=gpb_student_cancel_policy(payment,planned_arrival=planned_arrival,consumed=consumed,active=active)
    if not policy['payment_cancel_allowed']:
        fail('Отмена недоступна после предполагаемого прибытия, заселения или закрытия заявки. Обратитесь к администратору.',409)
    # Old clients only consented to a refundable cancellation. Never change
    # that intent to non-refundable if the timer elapsed while confirming.
    expected=True if refund_expected is None else refund_expected
    if expected!=policy['payment_refund_allowed']:
        fail('Условия отмены изменились. Обновите страницу и подтвердите отмену повторно.',409)
    db.execute(text("SELECT set_config('dorm_booking.gpb_student_cancel_order',:id,true),"
                    "set_config('dorm_booking.gpb_student_cancel_refund',:refund,true)"),
               {'id':payment['id'],'refund':'yes' if expected else 'no'})


@app.get('/api/booking-bundles/mine')
def my_booking_bundles(background_tasks:BackgroundTasks,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'STUDENT')
    events=expire_booking_bundles(db)
    groups=rows(db,"""SELECT g.id,g.kind,g.status,g.expires_at,g.check_in,g.created_at,g.expected_count,clock_timestamp() AS server_now,
       CASE WHEN NOT EXISTS(SELECT 1 FROM dorm_booking.bookings bk WHERE bk.bundle_id=g.id AND bk.status='CONFIRMED' AND bk.actual_check_in_at IS NOT NULL) THEN (SELECT max(bk.admin_confirmed_at+bk.cancellation_hours_snapshot*interval '1 hour') FROM dorm_booking.bookings bk WHERE bk.bundle_id=g.id AND bk.status='CONFIRMED' AND bk.auto_confirmed) END AS self_cancel_until,
       (SELECT sum(bk.booking_amount) FROM dorm_booking.bookings bk WHERE bk.bundle_id=g.id) AS total_booking_amount,
       (SELECT sum(bk.booking_offset_amount) FROM dorm_booking.bookings bk WHERE bk.bundle_id=g.id) AS booking_offset_amount,
       EXISTS(SELECT 1 FROM dorm_booking.bookings bk WHERE bk.bundle_id=g.id AND bk.auto_confirmed) AS auto_confirmed,
       bu.name AS building_name,r.room_number, (lower(i.login)=lower(:login)) AS is_initiator,
       i.login AS initiator_login, EXISTS(SELECT 1 FROM dorm_booking.bookings bk JOIN dorm_booking.users p ON p.id=bk.person_user_id
          WHERE bk.bundle_id=g.id AND lower(p.login)=lower(:login) AND bk.bundle_reply='WAITING') AS needs_reply
       FROM dorm_booking.booking_bundles g JOIN dorm_booking.users i ON i.id=g.initiator_id
       JOIN dorm_booking.rooms r ON r.id=g.room_id JOIN dorm_booking.buildings bu ON bu.id=r.building_id
       WHERE g.home_org_id=:org AND (lower(i.login)=lower(:login) OR EXISTS(SELECT 1 FROM dorm_booking.bookings bk
       JOIN dorm_booking.users p ON p.id=bk.person_user_id WHERE bk.bundle_id=g.id AND p.organization_id=:org AND lower(p.login)=lower(:login)))
       ORDER BY g.created_at DESC""",org=u['organization_id'],login=u['login'])
    participants_by_group = {}
    if groups:
        participants = rows(db,"""SELECT bk.bundle_id,bk.id AS booking_id,bk.application_number,p.login,b.bed_number,bk.bundle_reply AS reply,bk.status,
              CASE WHEN lower(p.login)=lower(:login) THEN bp.check_out_date END AS check_out,
              CASE WHEN lower(p.login)=lower(:login) THEN bk.booking_amount END AS booking_amount,
              CASE WHEN lower(p.login)=lower(:login) AND bk.cancelled_by_user_id IS NOT NULL THEN bk.cancel_reason END AS cancel_reason FROM dorm_booking.bookings bk
              JOIN dorm_booking.users p ON p.id=bk.person_user_id JOIN dorm_booking.bed_periods bp ON bp.id=bk.bed_period_id
              JOIN dorm_booking.beds b ON b.id=bp.bed_id WHERE bk.bundle_id=ANY(:ids)
              ORDER BY bk.bundle_id,bk.id""",ids=[g['id'] for g in groups],login=u['login'])
        for participant in participants:
            group_id=participant['bundle_id']
            participants_by_group.setdefault(group_id,[]).append({k:v for k,v in participant.items() if k!='bundle_id'})
    bundle_payments={p['bundle_id']:p for p in rows(db,"""SELECT p.bundle_id,p.state,p.capture_due_at,
        clock_timestamp() AS server_now,EXISTS(SELECT 1 FROM dorm_booking.bookings bk WHERE bk.bundle_id=p.bundle_id
            AND (bk.actual_check_in_at IS NOT NULL OR bk.status IN ('NO_SHOW','COMPLETED'))) AS consumed,
        (SELECT CASE WHEN count(*)=count(bk.planned_arrival_at) THEN min(bk.planned_arrival_at) END
         FROM dorm_booking.bookings bk WHERE bk.bundle_id=p.bundle_id) AS planned_arrival_at
        FROM dorm_booking.gpb_payment_orders p WHERE p.bundle_id=ANY(CAST(:ids AS bigint[]))""",ids=[g['id'] for g in groups])} if groups else {}
    for g in groups:
        g['participants']=participants_by_group.get(g['id'],[])
        payment=bundle_payments.get(g['id'])
        if payment:
            g['payment_provider']='GPB_TEST'
            g['payment_status']=payment['state']
            g.update(gpb_student_cancel_policy(payment,planned_arrival=payment['planned_arrival_at'],
                consumed=payment['consumed'],active=g['status'] in ('PENDING_ADMIN','CONFIRMED'),initiator=g['is_initiator']))
        # Membership was verified above. Share the common number and places,
        # but not another participant's individual fee or technical period.
        g['display_booking_id']=next((p.get('application_number') or p['booking_id'] for p in g['participants']
            if p['login'].lower()==g['initiator_login'].lower()),None)
    db.commit()
    for event in events: _schedule_onec_system_event(background_tasks,event)
    return groups


class BundleDecisionIn(BaseModel):
    action: Literal['accept','decline','cancel']
    refund_expected: Optional[bool] = None


@app.post('/api/booking-bundles/{bundle_id}/decision')
def booking_bundle_decision(bundle_id:int,body:BundleDecisionIn,background_tasks:BackgroundTasks,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'STUDENT')
    try:
        group=row(db,"""SELECT g.*,i.login AS initiator_login FROM dorm_booking.booking_bundles g JOIN dorm_booking.users i ON i.id=g.initiator_id
            WHERE g.id=:id AND g.home_org_id=:org FOR UPDATE OF g""",id=bundle_id,org=u['organization_id'])
        if not group: fail('Заявка не найдена',404)
        mine=rows(db,"""SELECT bk.id,bk.bundle_reply,bk.admin_confirmed_at FROM dorm_booking.bookings bk JOIN dorm_booking.users p ON p.id=bk.person_user_id
            WHERE bk.bundle_id=:id AND p.organization_id=:org AND lower(p.login)=lower(:login)""",id=bundle_id,org=u['organization_id'],login=u['login'])
        if not mine: fail('Заявка не найдена',404)
        before=bundle_event_snapshot(db,bundle_id)
        if group['status']=='WAITING' and scalar(db,'SELECT expires_at<=clock_timestamp() FROM dorm_booking.booking_bundles WHERE id=:id',id=bundle_id):
            scalar(db,"SELECT dorm_booking.close_booking_bundle(:id,'EXPIRED')",id=bundle_id)
            events=bundle_events(db,bundle_id,before,f'/api/booking-bundles/{bundle_id}/decision');db.commit()
            for event in events: _schedule_onec_system_event(background_tasks,event)
            return {'status':'EXPIRED'}
        initiator=group['initiator_login'].lower()==u['login'].lower()
        if body.action=='cancel':
            if not initiator: fail('Отменить всю заявку может только инициатор',403)
            if group['status']=='CONFIRMED' and scalar(db,"SELECT EXISTS(SELECT 1 FROM dorm_booking.bookings WHERE bundle_id=:id AND actual_check_in_at IS NOT NULL AND status='CONFIRMED')",id=bundle_id):
                fail('После заселения обратитесь к администратору.',409)
            # The parent lock is also taken by the 1C arrival endpoint.
            members=rows(db,"SELECT status,actual_check_in_at,planned_arrival_at FROM dorm_booking.bookings WHERE bundle_id=:id ORDER BY id FOR UPDATE",id=bundle_id)
            payment=row(db,"""SELECT id,state,capture_due_at,clock_timestamp() AS server_now FROM dorm_booking.gpb_payment_orders WHERE bundle_id=:id FOR UPDATE""",id=bundle_id)
            if payment:
                planned=min((m['planned_arrival_at'] for m in members),default=None) if members and all(m['planned_arrival_at'] for m in members) else None
                consumed=not members or any(m['actual_check_in_at'] is not None or m['status'] in ('NO_SHOW','COMPLETED') for m in members)
                gpb_student_cancel_intent(db,payment,planned,consumed,group['status'] in ('PENDING_ADMIN','CONFIRMED'),body.refund_expected)
            elif group['status']=='CONFIRMED' and not scalar(db,"SELECT EXISTS(SELECT 1 FROM dorm_booking.bookings WHERE bundle_id=:id AND status='CONFIRMED' AND auto_confirmed AND admin_confirmed_at+cancellation_hours_snapshot*interval '1 hour'>clock_timestamp())",id=bundle_id):
                fail('Срок самостоятельной отмены истёк. Обратитесь к администратору.',409)
            if group['status'] not in ('WAITING','PENDING_ADMIN','CONFIRMED'): fail('Заявка уже закрыта',409)
            if not scalar(db,"SELECT dorm_booking.close_booking_bundle(:id,'CANCELLED')",id=bundle_id):
                fail('Заявка уже закрыта',409)
            status='CANCELLED'
        else:
            if initiator or group['status']!='WAITING' or not any(x['bundle_reply']=='WAITING' for x in mine):
                fail('Подтверждение уже обработано',409)
            db.execute(text("UPDATE dorm_booking.bookings SET bundle_reply=:reply WHERE id=ANY(:ids) AND bundle_reply='WAITING'"),{'reply':'ACCEPTED' if body.action=='accept' else 'DECLINED','ids':[x['id'] for x in mine]})
            if body.action=='decline':
                scalar(db,"SELECT dorm_booking.close_booking_bundle(:id,'DECLINED')",id=bundle_id); status='DECLINED'
            else:
                try:
                    with db.begin_nested():
                        scalar(db,'SELECT dorm_booking.confirm_booking_bundle(:id)',id=bundle_id)
                except SQLAlchemyError:
                    scalar(db,"SELECT dorm_booking.close_booking_bundle(:id,'CANCELLED')",id=bundle_id)
                status=scalar(db,'SELECT status FROM dorm_booking.booking_bundles WHERE id=:id',id=bundle_id)
        log(db,u,'BOOKING_BUNDLE_'+body.action.upper(),'booking_bundles',bundle_id,status)
        events=bundle_events(db,bundle_id,before,f'/api/booking-bundles/{bundle_id}/decision')
        db.commit()
        for event in events: _schedule_onec_system_event(background_tasks,event)
        return {'status':status}
    except HTTPException:
        db.rollback();raise
    except SQLAlchemyError as e:
        db.rollback();raise wrap_db_error(e)


# Expire reservations even when no participant visits the site. PostgreSQL row locks
# and SKIP LOCKED make this safe with multiple API workers.
_bundle_expiry_stop = None

@app.on_event('startup')
def start_bundle_expiry_worker():
    import threading
    global _bundle_expiry_stop
    _bundle_expiry_stop=threading.Event()
    stop=_bundle_expiry_stop
    def loop():
        global engine
        while not stop.wait(15):
            try:
                if engine is None: engine=create_engine(DATABASE_URL,pool_pre_ping=True,future=True)
                with Session(engine) as db:
                    events=expire_booking_bundles(db);db.commit()
                for event in events: _deliver_onec_system_event(event)
            except Exception:
                logging.getLogger('dorm_booking.bundles').exception('Booking bundle expiration failed')
            try:
                if engine is not None:
                    with Session(engine) as db:
                        expire_joint_invite_links(db);db.commit()
            except Exception:
                logging.getLogger('dorm_booking.bundles').exception('Joint invitation expiration failed')
    threading.Thread(target=loop,name='booking-bundle-expiry',daemon=True).start()

@app.on_event('shutdown')
def stop_bundle_expiry_worker():
    if _bundle_expiry_stop is not None: _bundle_expiry_stop.set()


BOOKINGS_QUERY="""
 SELECT bk.id,bk.application_number,bk.organization_id,bk.booking_mode,bk.person_user_id,bk.bundle_id,bk.bundle_reply,
 bg.status AS bundle_status,bg.kind AS bundle_kind,
 (bk.status='CONFIRMED' AND bk.actual_check_in_at IS NULL AND COALESCE(bk.planned_arrival_at<=now(),COALESCE(bp.check_in_date,qp.check_in_date)<=(now() AT TIME ZONE 'Europe/Moscow')::date)) AS no_show_allowed,
 initiator.login AS bundle_initiator_login,
 bk.management_organization_id,
 CASE WHEN bk.status='CANCELLED' AND bk.cancelled_by_user_id IS NOT NULL
      THEN 'CANCELLED_BY_ADMIN' ELSE bk.status END AS status,
 bk.cancel_reason,bk.cancelled_by_user_id,bk.actual_check_in_at,bk.planned_arrival_at,
 to_char(bk.planned_arrival_at AT TIME ZONE host.timezone,'HH24:MI') AS planned_arrival_time,
 bk.booking_amount,bk.booking_offset_percent,bk.booking_offset_amount,bk.tariff_amount_snapshot AS monthly_tariff_snapshot,bk.created_at,bk.admin_confirmed_at,bk.auto_confirmed,bk.cancellation_hours_snapshot,
 bk.student_user_id,bk.guest_access_id,bk.tariff_id, home.short_name AS person_organization_name,
 pool.inventory_mode AS pool_inventory_mode,
 (SELECT count(*) FROM dorm_booking.quota_pool_beds member WHERE member.pool_id=pool.id)::INTEGER AS pool_linked_beds,
 COALESCE(bp.check_in_date,qp.check_in_date) AS check_in,
 COALESCE(bp.check_out_date,qp.check_out_date) AS check_out,
 bp.bed_id, b.bed_number,r.room_number,f.floor_number, bu.name AS building_name,
 bu.id AS building_id,bu.address, c.id AS category_id, c.name AS category_name, concat_ws(' ',u.last_name,u.first_name,u.middle_name) AS full_name,u.gender,u.education_basis,u.login AS person_login
 FROM dorm_booking.bookings bk
 LEFT JOIN dorm_booking.booking_bundles bg ON bg.id=bk.bundle_id
 LEFT JOIN dorm_booking.users initiator ON initiator.id=bg.initiator_id
 LEFT JOIN dorm_booking.bed_periods bp ON bp.id=bk.bed_period_id
 LEFT JOIN dorm_booking.quota_slot_periods qp ON qp.id=bk.quota_slot_period_id
 LEFT JOIN dorm_booking.quota_slots qs ON qs.id=qp.slot_id
 LEFT JOIN dorm_booking.quota_pools pool ON pool.id=qs.pool_id
 LEFT JOIN dorm_booking.beds b ON b.id=bp.bed_id
 LEFT JOIN dorm_booking.rooms r ON r.id=b.room_id
 LEFT JOIN dorm_booking.floors f ON f.id=r.floor_id
 JOIN dorm_booking.tariffs t ON t.id=bk.tariff_id
 JOIN dorm_booking.comfort_categories c ON c.id=t.comfort_category_id
 JOIN dorm_booking.buildings bu ON bu.id=t.building_id
 JOIN dorm_booking.users u ON u.id=bk.person_user_id
 LEFT JOIN dorm_booking.organizations home ON home.id=u.organization_id
 JOIN dorm_booking.organizations host ON host.id=bk.organization_id
"""


def attach_accommodation_media(db, records):
    """Single batched lookup for both bookings and payment drafts, scoped to host."""
    if not records:return
    images=rows(db,"""SELECT organization_id,bed_id,comfort_category_id,building_id,relative_path,original_filename
      FROM dorm_booking.media_files WHERE organization_id=ANY(CAST(:orgs AS bigint[]))
        AND (bed_id=ANY(CAST(:beds AS bigint[])) OR comfort_category_id=ANY(CAST(:categories AS bigint[]))
             OR building_id=ANY(CAST(:buildings AS bigint[])))
      ORDER BY is_primary DESC,sort_order,id""",
      orgs=sorted({b['organization_id'] for b in records if b.get('organization_id') is not None}),
      beds=sorted({b['bed_id'] for b in records if b.get('bed_id') is not None}),
      categories=sorted({b['category_id'] for b in records if b.get('category_id') is not None}),
      buildings=sorted({b['building_id'] for b in records if b.get('building_id') is not None}))
    grouped={}
    for m in images:
        for field in ('bed_id','comfort_category_id','building_id'):
            if m.get(field) is not None:
                grouped.setdefault((m['organization_id'],field,m[field]),[]).append(m)
    for b in records:
        photos=[];seen=set()
        for field,record_field,source in (('bed_id','bed_id','BED'),('comfort_category_id','category_id','CATEGORY'),('building_id','building_id','BUILDING')):
            if b.get(record_field) is None:continue
            for m in grouped.get((b.get('organization_id'),field,b[record_field]),[]):
                path=media_location(m['relative_path'])
                if path in seen:continue
                seen.add(path);photos.append({'relative_path':path,'original_filename':m['original_filename'],'source':source})
        b['photos']=photos
        b['photo_url']=photos[0]['relative_path'] if photos else None


def accommodation_images(db, org_id, category_id, bed_id=None, building_id=None):
    records=[dict(organization_id=org_id,category_id=category_id,bed_id=bed_id,building_id=building_id)]
    attach_accommodation_media(db,records)
    photos=records[0]['photos']
    return [image for image in photos if image['source']==photos[0]['source']] if photos else []


@app.get('/api/bookings/mine')
def my_bookings(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'STUDENT','GUEST')
    if u['role'] == 'STUDENT':
        bookings=rows(db,BOOKINGS_QUERY+''' WHERE u.organization_id=:org AND u.role='STUDENT'
            AND lower(u.login)=lower(:login) ORDER BY bk.created_at DESC''',
            org=u['organization_id'],login=u['login'])
    else:
        bookings=rows(db,BOOKINGS_QUERY+' WHERE bk.person_user_id=:uid ORDER BY bk.created_at DESC',uid=u['id'])
    if u['role'] == 'STUDENT' and student_dormitory_assignment_required(db,u['organization_id']):
        server_now = scalar(db, 'SELECT clock_timestamp()')
        for booking in bookings:
            confirmed_at = booking.get('admin_confirmed_at')
            if booking.get('status') == 'CONFIRMED' and booking.get('auto_confirmed') and confirmed_at and not booking.get('actual_check_in_at'):
                booking['self_cancel_until'] = confirmed_at + timedelta(seconds=cancellation_seconds(booking.get('cancellation_hours_snapshot',DEFAULT_CANCELLATION_HOURS)))
                booking['self_cancel_server_now'] = server_now
    if bookings:
        payment_rows=rows(db,"""SELECT booking_id,state,capture_due_at,authorized_at,amount_minor,clock_timestamp() AS server_now
            FROM dorm_booking.gpb_payment_orders WHERE booking_id=ANY(CAST(:ids AS bigint[]))""",
            ids=[b['id'] for b in bookings if not b.get('bundle_id')])
        payments={p['booking_id']:p for p in payment_rows}
        for booking in bookings:
            p=payments.get(booking['id'])
            if not p: continue
            booking['payment_provider']='GPB_TEST'
            booking['payment_status']=p['state']
            booking['payment_amount']=p['amount_minor']/100
            booking['payment_capture_due_at']=p['capture_due_at']
            booking.update(gpb_student_cancel_policy(p,planned_arrival=booking['planned_arrival_at'],
                consumed=bool(booking['actual_check_in_at']),active=booking['status'] in ('PENDING_ADMIN','CONFIRMED')))
    attach_accommodation_media(db,bookings)
    return bookings


class StudentCancelIn(BaseModel):
    refund_expected: Optional[bool] = None


@app.post('/api/bookings/{booking_id}/cancel')
def student_cancel(booking_id:int,background_tasks:BackgroundTasks,db:Session=Depends(db_session),u:dict=Depends(current_user),body:Optional[StudentCancelIn]=None):
    roles(u,'STUDENT','GUEST')
    try:
        owner_user_id = u['id']
        if u['role'] == 'STUDENT':
            owner = row(db, """SELECT bk.person_user_id, bk.organization_id AS booking_organization_id, owner.login, owner.organization_id, owner.role
                FROM dorm_booking.bookings bk
                JOIN dorm_booking.users owner ON owner.id=bk.person_user_id
                WHERE bk.id=:bid AND owner.organization_id=:org""",
                bid=booking_id, org=u['organization_id'])
            if not owner or owner['role'] != 'STUDENT' or owner['organization_id'] != u['organization_id'] or str(owner['login']).casefold() != str(u['login']).casefold():
                fail('Заявка не найдена',404)
            owner_user_id = owner['person_user_id']
            booking_context = _onec_booking_context(db, booking_id, int(owner['booking_organization_id']))
        else:
            booking_context = row(db, """SELECT bk.id,bk.application_number,bk.organization_id,bk.booking_mode,bk.status,
                bp.bed_id,sl.pool_id,qp.id AS quota_slot_period_id,
                COALESCE(bp.check_in_date,qp.check_in_date) AS check_in_date,
                COALESCE(bp.check_out_date,qp.check_out_date) AS check_out_date
              FROM dorm_booking.bookings bk
              LEFT JOIN dorm_booking.bed_periods bp ON bp.id=bk.bed_period_id
              LEFT JOIN dorm_booking.quota_slot_periods qp ON qp.id=bk.quota_slot_period_id
              LEFT JOIN dorm_booking.quota_slots sl ON sl.id=qp.slot_id
              WHERE bk.id=:bid AND bk.person_user_id=:uid""", bid=booking_id, uid=owner_user_id)
        if not booking_context:
            fail('Заявка не найдена',404)
        if scalar(db,'SELECT bundle_id FROM dorm_booking.bookings WHERE id=:id',id=booking_id):
            fail('Используйте карточку общей заявки для отмены',409)
        locked=row(db,'SELECT status,actual_check_in_at,planned_arrival_at FROM dorm_booking.bookings WHERE id=:id FOR UPDATE',id=booking_id)
        if not locked or locked['actual_check_in_at']:
            fail('После заселения обратитесь к администратору.',409)
        bed_id = int(booking_context['bed_id']) if booking_context.get('bed_id') else None
        pool_id = int(booking_context['pool_id']) if booking_context.get('pool_id') else None
        previous_bed_status = None
        if bed_id:
            before = _onec_bed_registry_row(db, int(booking_context['organization_id']), bed_id)
            previous_bed_status = before.get('occupancy_status') if before else None
        payment=row(db,"""SELECT id,state,capture_due_at,clock_timestamp() AS server_now FROM dorm_booking.gpb_payment_orders
            WHERE booking_id=:bid FOR UPDATE""",bid=booking_id)
        if payment:
            gpb_student_cancel_intent(db,payment,locked['planned_arrival_at'],bool(locked['actual_check_in_at']),
                                      locked['status'] in ('PENDING_ADMIN','CONFIRMED'),body.refund_expected if body else None)
            if not scalar(db,"UPDATE dorm_booking.bookings SET status='CANCELLED',cancelled_at=clock_timestamp() WHERE id=:bid AND person_user_id=:uid AND status IN ('PENDING_ADMIN','CONFIRMED') AND actual_check_in_at IS NULL RETURNING id",bid=booking_id,uid=owner_user_id):
                fail('Бронирование уже закрыто.',409)
        else:
            scalar(db,'SELECT dorm_booking.cancel_booking_by_student(:bid,:uid)',bid=booking_id,uid=owner_user_id)
        log(db,u,'BOOKING_CANCELLED','bookings',booking_id,'Отмена пользователем')
        after = _onec_bed_registry_row(db, int(booking_context['organization_id']), bed_id) if bed_id else None
        event = {
            'event_id': str(uuid.uuid4()), 'organization_id': int(booking_context['organization_id']),
            'source_method': 'POST', 'source_path': f'/api/bookings/{booking_id}/cancel', 'source_status_code': 200,
            'event_type': 'BOOKING_CANCELLED', 'booking_id': int(booking_id),
            'booking_mode': booking_context['booking_mode'], 'bed_id': bed_id, 'pool_id': pool_id,
            'previous_occupancy_status': previous_bed_status or ('SLOT_RESERVED' if pool_id else None),
            'occupancy_status': (after.get('occupancy_status') if after else ('SLOT_FREE' if pool_id else None)),
            'check_in_date': str(booking_context['check_in_date'])[:10] if booking_context.get('check_in_date') else None,
            'check_out_date': str(booking_context['check_out_date'])[:10] if booking_context.get('check_out_date') else None,
            'summary': f'Пользователь отменил заявку №{booking_context.get("application_number") or booking_id}' + (f' · место {bed_id}' if bed_id else f' · пул {pool_id}') + (f' · {str(booking_context["check_in_date"])[:10]} — {str(booking_context["check_out_date"])[:10]}' if booking_context.get('check_in_date') and booking_context.get('check_out_date') else ''),
        }
        _store_onec_system_event(db, event)
        final_state=scalar(db,'SELECT state FROM dorm_booking.gpb_payment_orders WHERE id=:id',id=payment['id']) if payment else None
        db.commit()
        _schedule_onec_system_event(background_tasks, event)
        return {'ok':True,**({'payment_status':final_state} if payment else {})}
    except HTTPException:
        db.rollback()
        raise
    except SQLAlchemyError as e:
        db.rollback()
        raise wrap_db_error(e)


def org_admin(u):
    roles(u,'ORG_ADMIN')
    return u['organization_id']


# University-to-university grants. Canonical inventory is always owned by the source.
class UniversityBedTransferIn(BaseModel):
    bed_ids: list[int] = Field(default_factory=list, max_length=10000)
    expected_bed_ids: list[int] = Field(max_length=10000)


class UniversityTransferPauseIn(BaseModel):
    paused: bool


def university_transfer_scope(db, u, write=False):
    oid = university_admin(db, u)
    if write and u.get('platform_support_mode'):
        fail('Передача доступна только администратору вуза', 403)
    return oid


@app.get('/api/admin/university-transfers')
def university_transfers(db: Session=Depends(db_session), u: dict=Depends(current_user)):
    oid = university_transfer_scope(db, u)
    partners = rows(db, """SELECT o.id,o.name,o.short_name,o.city,o.brand_logo_url,o.status,o.platform_blocked_at
      FROM dorm_booking.university_partnerships p JOIN dorm_booking.organizations o
        ON o.id=CASE WHEN p.first_id=:org THEN p.second_id ELSE p.first_id END
      WHERE (p.first_id=:org OR p.second_id=:org) AND o.organization_type='UNIVERSITY'
      ORDER BY lower(COALESCE(o.short_name,o.name)),o.id""", org=oid)
    items = rows(db, """SELECT x.*,dorm_booking.university_bed_transfer_busy(x.bed_id) AS busy,
      recipient.name AS recipient_name, (x.recipient_id=:org) AS read_only,
      EXISTS(SELECT 1 FROM dorm_booking.bed_periods bp WHERE bp.bed_id=x.bed_id AND bp.status='ACTIVE'
        AND bp.check_in_date<= (now() AT TIME ZONE 'Europe/Moscow')::date AND bp.check_out_date>(now() AT TIME ZONE 'Europe/Moscow')::date) AS occupied_now,
      (SELECT m.relative_path FROM dorm_booking.media_files m WHERE m.building_id=x.building_id ORDER BY m.is_primary DESC,m.sort_order,m.id LIMIT 1) AS photo_path
      FROM dorm_booking.university_transferred_inventory x JOIN dorm_booking.organizations recipient ON recipient.id=x.recipient_id
      WHERE x.owner_id=:org OR x.recipient_id=:org ORDER BY x.building_name,x.floor_number,x.room_number,x.bed_number""", org=oid)
    for item in items:
        item['photo_url']=media_location(item['photo_path']) if item.get('photo_path') else None
        item.pop('photo_path',None)
    return {'organization_id':oid,'partners':partners,'incoming':[x for x in items if x['recipient_id']==oid],
            'outgoing':[x for x in items if x['owner_id']==oid], 'read_only':bool(u.get('platform_support_mode'))}


@app.get('/api/admin/university-transfers/partners')
def university_transfer_partners(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=university_transfer_scope(db,u)
    partners=rows(db,"""WITH related AS (
        SELECT CASE WHEN first_id=:org THEN second_id ELSE first_id END AS id
        FROM dorm_booking.university_partnerships WHERE first_id=:org OR second_id=:org
      ), counts AS (
        SELECT recipient_id AS id,count(*) AS outgoing,0::bigint AS incoming
          FROM dorm_booking.university_bed_transfers WHERE owner_id=:org GROUP BY recipient_id
        UNION ALL SELECT owner_id,0::bigint,count(*) FROM dorm_booking.university_bed_transfers WHERE recipient_id=:org GROUP BY owner_id
      ), totals AS (SELECT id,sum(outgoing)::int AS outgoing,sum(incoming)::int AS incoming FROM counts GROUP BY id)
      SELECT o.id,o.name,o.short_name,o.city,o.brand_logo_url,o.status,o.platform_blocked_at,
        COALESCE(t.outgoing,0) AS outgoing,COALESCE(t.incoming,0) AS incoming,
        EXISTS(SELECT 1 FROM dorm_booking.university_transfer_booking_pauses p WHERE p.owner_id=o.id AND p.recipient_id=:org) AS paused
      FROM related r JOIN dorm_booking.organizations o ON o.id=r.id LEFT JOIN totals t ON t.id=o.id
      ORDER BY lower(COALESCE(o.short_name,o.name)),o.id""",org=oid)
    return {'partners':partners,'read_only':bool(u.get('platform_support_mode'))}


@app.get('/api/admin/university-transfers/buildings')
def university_received_buildings(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=university_transfer_scope(db,u)
    return rows(db,"""WITH scoped AS MATERIALIZED (
      SELECT x.bed_id,x.owner_id,r.building_id,b.status AS bed_status,
          EXISTS(SELECT 1 FROM dorm_booking.bed_periods bp
           LEFT JOIN dorm_booking.bookings bk ON bk.bed_period_id=bp.id
           WHERE bp.bed_id=b.id AND bp.status='ACTIVE'
           AND bp.check_in_date<=(now() AT TIME ZONE 'Europe/Moscow')::date
           AND bp.check_out_date>(now() AT TIME ZONE 'Europe/Moscow')::date
           AND (bp.period_type='EXISTING_OCCUPANCY' OR (bk.status='CONFIRMED' AND bk.actual_check_in_at IS NOT NULL))) AS occupied,
          EXISTS(SELECT 1 FROM dorm_booking.bed_periods bp WHERE bp.bed_id=b.id AND bp.status='ACTIVE'
           AND bp.check_in_date<=(now() AT TIME ZONE 'Europe/Moscow')::date
           AND bp.check_out_date>(now() AT TIME ZONE 'Europe/Moscow')::date) AS blocked
      FROM dorm_booking.university_bed_transfers x JOIN dorm_booking.beds b ON b.id=x.bed_id
      JOIN dorm_booking.rooms r ON r.id=b.room_id WHERE x.recipient_id=:org
    ), counts AS (
      SELECT s.building_id,s.owner_id,count(*) FILTER(WHERE s.bed_status<>'ARCHIVED')::int AS total_beds,
        count(*) FILTER(WHERE s.bed_status<>'ARCHIVED' AND s.occupied)::int AS occupied_beds,
        count(*) FILTER(WHERE a.bed_id IS NOT NULL AND NOT s.blocked
          AND NOT EXISTS(SELECT 1 FROM dorm_booking.university_transfer_booking_pauses p WHERE p.owner_id=s.owner_id AND p.recipient_id=:org))::int AS free_beds
      FROM scoped s LEFT JOIN dorm_booking.available_now_beds a ON a.bed_id=s.bed_id
      GROUP BY s.building_id,s.owner_id
    ) SELECT bu.id,bu.name,bu.address,bu.district,bu.building_layout,bu.allow_guests,bu.settlement_category,bu.status,
      c.owner_id,o.short_name AS owner_short_name,c.total_beds,c.occupied_beds,c.free_beds,
      (SELECT CASE WHEN m.relative_path LIKE '/media/%' OR m.relative_path LIKE '/api/media/s3/%' THEN m.relative_path
             ELSE '/media/' || ltrim(m.relative_path,'/') END FROM dorm_booking.media_files m WHERE m.building_id=bu.id
       ORDER BY m.is_primary DESC,m.sort_order,m.id LIMIT 1) AS photo_url
      FROM counts c JOIN dorm_booking.buildings bu ON bu.id=c.building_id JOIN dorm_booking.organizations o ON o.id=c.owner_id
      ORDER BY lower(o.short_name),bu.name,bu.id""",org=oid)


@app.get('/api/admin/university-transfers/{recipient_id}/beds')
def university_transfer_candidates(recipient_id: int, db: Session=Depends(db_session), u: dict=Depends(current_user)):
    oid = university_transfer_scope(db,u)
    if recipient_id==oid or not scalar(db,"SELECT 1 FROM dorm_booking.university_partnerships WHERE first_id=LEAST(:org,:id) AND second_id=GREATEST(:org,:id)",org=oid,id=recipient_id):
        fail('Вуз не найден',404)
    return rows(db,"""SELECT b.id AS bed_id,b.bed_number,b.status,bu.name AS building_name,bu.id AS building_id,
      f.floor_number,r.room_number,r.id AS room_id,x.recipient_id,
      dorm_booking.university_bed_transfer_busy(b.id) AS busy,
      (b.status='ACTIVE' AND r.status='ACTIVE' AND f.status='ACTIVE' AND bu.status='ACTIVE'
       AND (bl.id IS NULL OR bl.status='ACTIVE')) AS published
      FROM dorm_booking.beds b JOIN dorm_booking.rooms r ON r.id=b.room_id
      JOIN dorm_booking.floors f ON f.id=r.floor_id JOIN dorm_booking.buildings bu ON bu.id=r.building_id
      LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id
      LEFT JOIN dorm_booking.university_bed_transfers x ON x.bed_id=b.id
      WHERE b.organization_id=:org AND (b.status='ACTIVE' OR x.recipient_id=:recipient)
      ORDER BY bu.name,f.floor_number,r.room_number,b.bed_number,b.id""",org=oid,recipient=recipient_id)


@app.put('/api/admin/university-transfers/{recipient_id}/beds')
def university_transfer_save(recipient_id:int, body:UniversityBedTransferIn, db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=university_transfer_scope(db,u,write=True)
    wanted=set(body.bed_ids)
    if recipient_id==oid or any(i<=0 for i in wanted): fail('Неверные параметры передачи',422)
    try:
        # Serialize edits of a pair, and lock the canonical beds in stable order.
        db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:key))"),{'key':f'university-transfer:{oid}:{recipient_id}'})
        partner=row(db,"""SELECT o.id,o.status,o.platform_blocked_at FROM dorm_booking.organizations o JOIN dorm_booking.university_partnerships p ON p.first_id=LEAST(:org,o.id) AND p.second_id=GREATEST(:org,o.id) WHERE o.id=:id AND o.organization_type='UNIVERSITY' FOR SHARE OF p,o""",org=oid,id=recipient_id)
        if not partner: fail('Передача возможна только вузу',403)
        existing={x['bed_id'] for x in rows(db,"SELECT bed_id FROM dorm_booking.university_bed_transfers WHERE owner_id=:org AND recipient_id=:recipient",org=oid,recipient=recipient_id)}
        if existing!=set(body.expected_bed_ids):
            fail('Состав передачи изменился. Откройте список заново.',409)
        added,removed=wanted-existing,existing-wanted
        if added and (partner['status']!='ACTIVE' or partner['platform_blocked_at'] is not None): fail('Вуз-получатель отключён',409)
        changed=sorted(added|removed)
        if changed:
            locked=rows(db,"SELECT id FROM dorm_booking.beds WHERE organization_id=:org AND id=ANY(:ids) ORDER BY id FOR UPDATE",org=oid,ids=changed)
            if len(locked)!=len(changed): fail('Можно передавать только собственные места',403)
            unavailable=rows(db,"""SELECT b.id FROM dorm_booking.beds b JOIN dorm_booking.rooms r ON r.id=b.room_id
               JOIN dorm_booking.floors f ON f.id=r.floor_id JOIN dorm_booking.buildings bu ON bu.id=r.building_id
               LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id
               WHERE b.id=ANY(:ids) AND (dorm_booking.university_bed_transfer_busy(b.id)
               OR (b.id=ANY(CAST(:added AS bigint[])) AND (b.status<>'ACTIVE' OR r.status<>'ACTIVE' OR f.status<>'ACTIVE' OR bu.status<>'ACTIVE' OR (bl.id IS NOT NULL AND bl.status<>'ACTIVE') OR EXISTS(SELECT 1 FROM dorm_booking.university_bed_transfers x WHERE x.bed_id=b.id))))""",ids=changed,added=sorted(added))
            if unavailable: fail('Места нельзя изменить: '+', '.join(str(x['id']) for x in unavailable)+' (бронь, пул, неактивное или уже переданное место)',409)
            db.execute(text("SELECT set_config('dorm_booking.transfer_actor',:actor,true)"),{'actor':str(u['id'])})
            for bid in sorted(added):
                db.execute(text("INSERT INTO dorm_booking.university_bed_transfers(bed_id,owner_id,recipient_id,created_by) VALUES(:bed,:org,:recipient,:actor)"),dict(bed=bid,org=oid,recipient=recipient_id,actor=u['id']))
            if removed: db.execute(text("DELETE FROM dorm_booking.university_bed_transfers WHERE owner_id=:org AND recipient_id=:recipient AND bed_id=ANY(:ids)"),dict(org=oid,recipient=recipient_id,ids=sorted(removed)))
            for org in (oid,recipient_id):
                log(db,u,'UNIVERSITY_BED_TRANSFER_CHANGED','organizations',recipient_id,'Изменён состав переданных мест',{'owner_id':oid,'recipient_id':recipient_id,'added':sorted(added),'removed':sorted(removed)},org_id=org)
        db.commit()
        return {'ok':True,'added':len(added),'removed':len(removed),'total':len(wanted)}
    except HTTPException:
        db.rollback(); raise
    except SQLAlchemyError as e:
        db.rollback(); raise wrap_db_error(e)


class UniversityTransferSelectionIn(BaseModel):
    bed_ids: list[int] = Field(min_length=1,max_length=10000)
    return_beds: bool = False


@app.post('/api/admin/university-transfers/{recipient_id}/selection')
def university_transfer_selection(recipient_id:int,body:UniversityTransferSelectionIn,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=university_transfer_scope(db,u,write=True)
    requested=set(body.bed_ids)
    if any(i<=0 for i in requested): fail('Неверные ID мест',422)
    existing={x['bed_id'] for x in rows(db,"SELECT bed_id FROM dorm_booking.university_bed_transfers WHERE owner_id=:org AND recipient_id=:recipient",org=oid,recipient=recipient_id)}
    if body.return_beds and not requested<=existing: fail('Выбранные места не переданы этому вузу',409)
    wanted=existing-requested if body.return_beds else existing|requested
    if len(wanted)>10000: fail('Превышен допустимый размер передачи',422)
    return university_transfer_save(recipient_id,UniversityBedTransferIn(bed_ids=sorted(wanted),expected_bed_ids=sorted(existing)),db,u)


@app.post('/api/admin/university-transfers/{partner_id}/terminate')
def university_transfer_terminate(partner_id:int,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=university_transfer_scope(db,u,write=True)
    a,b=sorted((oid,partner_id))
    if a==b: fail('Неверный партнёр',422)
    try:
        db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:key))"),{'key':f'university-partnership:{a}:{b}'})
        if not row(db,"SELECT first_id FROM dorm_booking.university_partnerships WHERE first_id=:a AND second_id=:b FOR UPDATE",a=a,b=b): fail('Партнёрство не найдено',404)
        if scalar(db,"SELECT EXISTS(SELECT 1 FROM dorm_booking.university_bed_transfers WHERE partnership_first_id=:a AND partnership_second_id=:b)",a=a,b=b):
            fail('Сначала верните все переданные места в реестре с учётом бронирований',409)
        db.execute(text("DELETE FROM dorm_booking.university_transfer_booking_pauses WHERE (owner_id=:a AND recipient_id=:b) OR (owner_id=:b AND recipient_id=:a)"),dict(a=a,b=b))
        db.execute(text("DELETE FROM dorm_booking.university_partnerships WHERE first_id=:a AND second_id=:b"),dict(a=a,b=b))
        for org in (a,b): log(db,u,'UNIVERSITY_PARTNERSHIP_CHANGED','organizations',b if org==a else a,'Партнёрство прекращено',{'first_id':a,'second_id':b,'active':False},org_id=org)
        db.commit()
        return {'ok':True}
    except HTTPException:
        db.rollback();raise
    except SQLAlchemyError as e:
        db.rollback();raise wrap_db_error(e)


@app.post('/api/admin/university-transfers/{owner_id}/booking-pause')
def university_transfer_pause(owner_id:int,body:UniversityTransferPauseIn,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    recipient=university_transfer_scope(db,u,write=True)
    if owner_id==recipient: fail('Неверный владелец',422)
    try:
        db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:key))"),{'key':f'university-transfer:{owner_id}:{recipient}'})
        grants=rows(db,"""SELECT b.id FROM dorm_booking.beds b JOIN dorm_booking.university_bed_transfers x ON x.bed_id=b.id
         WHERE x.owner_id=:owner AND x.recipient_id=:recipient ORDER BY b.id FOR UPDATE OF b""",owner=owner_id,recipient=recipient)
        if not scalar(db,"SELECT 1 FROM dorm_booking.university_partnerships WHERE first_id=LEAST(:owner,:recipient) AND second_id=GREATEST(:owner,:recipient) FOR SHARE",owner=owner_id,recipient=recipient): fail('Партнёрство не найдено',404)
        current=bool(scalar(db,"SELECT EXISTS(SELECT 1 FROM dorm_booking.university_transfer_booking_pauses WHERE owner_id=:owner AND recipient_id=:recipient)",owner=owner_id,recipient=recipient))
        if current!=body.paused:
            if body.paused:
                db.execute(text("INSERT INTO dorm_booking.university_transfer_booking_pauses(owner_id,recipient_id) VALUES(:owner,:recipient) ON CONFLICT DO NOTHING"),dict(owner=owner_id,recipient=recipient))
            else:
                db.execute(text("DELETE FROM dorm_booking.university_transfer_booking_pauses WHERE owner_id=:owner AND recipient_id=:recipient"),dict(owner=owner_id,recipient=recipient))
            for org in (owner_id,recipient):
                log(db,u,'UNIVERSITY_TRANSFER_BOOKING_PAUSE','organizations',owner_id,'Изменена доступность переданных мест',{'owner_id':owner_id,'recipient_id':recipient,'paused':body.paused},org_id=org)
        db.commit(); return {'ok':True,'paused':body.paused}
    except HTTPException:
        db.rollback(); raise
    except SQLAlchemyError as e:
        db.rollback(); raise wrap_db_error(e)


# Partnership lifecycle: the original invitation row remains the unique university/operator pair.
@app.get('/api/admin/partners')
def admin_partners(db: Session = Depends(db_session), u: dict = Depends(current_user)):
    oid = org_admin(u)
    organization_type = u.get('organization_type') or scalar(
        db, "SELECT organization_type FROM dorm_booking.organizations WHERE id=:org", org=oid)
    if organization_type not in ('UNIVERSITY', 'APARTMENT_OPERATOR'):
        fail('Раздел партнёров доступен только университетам и гостиничным операторам', 403)
    if organization_type == 'UNIVERSITY':
        source = """FROM dorm_booking.partner_applications pa
          JOIN dorm_booking.organizations o ON o.id=pa.host_organization_id
          JOIN dorm_booking.organizations home ON home.id=:org
          JOIN dorm_booking.partner_invitations m ON m.application_id=pa.id AND m.university_id=:org
          WHERE pa.status='APPROVED' AND pa.host_removed_at IS NULL AND o.organization_type='APARTMENT_OPERATOR'"""
        scope = 'bk.organization_id=o.id AND student.organization_id=:org'
        group = 'Отели и общежития-партнёры'
    else:
        source = """FROM dorm_booking.partner_invitations m
          JOIN dorm_booking.partner_applications pa ON pa.id=m.application_id
          JOIN dorm_booking.organizations o ON o.id=m.university_id
          JOIN dorm_booking.organizations home ON home.id=:org
          WHERE pa.host_organization_id=:org AND pa.status='APPROVED' AND pa.host_removed_at IS NULL
            AND o.organization_type='UNIVERSITY'"""
        scope = 'bk.organization_id=:org AND student.organization_id=o.id'
        group = 'ВУЗы-партнёры'
    available = "(o.status='ACTIVE' AND o.platform_blocked_at IS NULL AND home.status='ACTIVE' AND home.platform_blocked_at IS NULL)"
    partners = rows(db, f"""SELECT o.id,o.name,o.short_name,o.organization_type,o.city,
        o.brand_logo_url,o.brand_logo_url AS logo_url,
        CASE WHEN o.organization_type='UNIVERSITY' THEN NULL ELSE pa.organization_type END AS partner_type,
        m.id AS invitation_id,COALESCE(m.status,'NONE') AS relationship_status,
        {available} AS organizations_available,m.reason,m.responded_at,
        m.commission_percent,m.contract_filename,m.contract_updated_at,
        (SELECT label_ru FROM dorm_booking.ref_status_partnership WHERE code=m.status) AS status_label,
        (SELECT count(DISTINCT all_m.university_id) FROM dorm_booking.partner_invitations all_m
          JOIN dorm_booking.partner_applications all_pa ON all_pa.id=all_m.application_id
          WHERE all_pa.host_organization_id=pa.host_organization_id AND all_pa.status='APPROVED'
            AND all_pa.host_removed_at IS NULL AND all_m.status IN ('ACCEPTED','BOOKING_PAUSED','BLOCKED'))::INTEGER AS total_partners,
        CASE WHEN m.status IN ('ACCEPTED','BOOKING_PAUSED') AND {available} THEN (SELECT count(*) FROM dorm_booking.buildings b
          WHERE b.organization_id=o.id)::INTEGER END AS buildings,
        CASE WHEN m.status IN ('ACCEPTED','BOOKING_PAUSED') AND {available} THEN (SELECT count(*) FROM dorm_booking.beds bed
          WHERE bed.organization_id=o.id AND bed.status <> 'ARCHIVED')::INTEGER END AS beds,
        (SELECT count(*) FROM dorm_booking.bookings bk JOIN dorm_booking.users student
          ON student.id=bk.student_user_id AND student.role='STUDENT' WHERE {scope})::INTEGER AS booking_attempts,
        (SELECT count(*) FROM dorm_booking.bookings bk JOIN dorm_booking.users student
          ON student.id=bk.student_user_id AND student.role='STUDENT' WHERE {scope}
          AND bk.status='CONFIRMED')::INTEGER AS confirmed_bookings
        {source} ORDER BY lower(COALESCE(o.short_name,o.name)),o.id""", org=oid)
    return {'organization_type': organization_type, 'partner_group_title': group, 'partners': partners,
            'read_only': bool(u.get('platform_support_mode')), 'statuses': status_catalog(db,'partnership')}


@app.get('/api/platform/partners')
def platform_partners(db: Session = Depends(db_session), u: dict = Depends(current_user)):
    roles(u, 'PLATFORM_ADMIN')
    universities = rows(db, """SELECT id,name,short_name,status,platform_blocked_at FROM dorm_booking.organizations
      WHERE organization_type='UNIVERSITY' ORDER BY lower(short_name),id""")
    partners = rows(db, """SELECT o.id,o.name,o.short_name,o.status,o.platform_blocked_at,pa.id AS application_id
      FROM dorm_booking.organizations o LEFT JOIN dorm_booking.partner_applications pa
        ON pa.host_organization_id=o.id AND pa.status='APPROVED' AND pa.host_removed_at IS NULL
      WHERE o.organization_type='APARTMENT_OPERATOR' ORDER BY lower(o.short_name),o.id""")
    links = rows(db, """SELECT m.id,m.university_id,m.partner_id,m.status,m.reason,
      m.responded_at,m.commission_percent,m.contract_filename,m.contract_updated_at,m.status_label
      FROM dorm_booking.partnerships m JOIN dorm_booking.partner_applications pa ON pa.id=m.application_id
      WHERE m.university_id IS NOT NULL AND m.partner_id IS NOT NULL AND pa.status='APPROVED'
        AND pa.host_removed_at IS NULL ORDER BY m.id""")
    return {'universities': universities, 'partners': partners, 'links': links, 'statuses': status_catalog(db,'partnership')}


class UniversityPartnershipIn(BaseModel):
    first_id: int = Field(gt=0)
    second_id: int = Field(gt=0)
    active: bool = True


@app.get('/api/platform/university-partnerships')
def platform_university_partnerships(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'PLATFORM_ADMIN')
    return rows(db,"""SELECT p.first_id,p.second_id,a.short_name AS first_name,b.short_name AS second_name,
      (SELECT count(*)::int FROM dorm_booking.university_bed_transfers t
       WHERE t.partnership_first_id=p.first_id AND t.partnership_second_id=p.second_id) AS bed_count
      FROM dorm_booking.university_partnerships p JOIN dorm_booking.organizations a ON a.id=p.first_id
      JOIN dorm_booking.organizations b ON b.id=p.second_id ORDER BY lower(a.short_name),lower(b.short_name)""")


@app.post('/api/platform/university-partnerships')
def platform_university_partnership_change(body:UniversityPartnershipIn,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'PLATFORM_ADMIN')
    a,b=sorted((body.first_id,body.second_id))
    if a==b: fail('Выберите два разных ВУЗа',422)
    try:
        db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:key))"),{'key':f'university-partnership:{a}:{b}'})
        orgs=rows(db,"""SELECT id,status,platform_blocked_at FROM dorm_booking.organizations
          WHERE id IN (:a,:b) AND organization_type='UNIVERSITY' ORDER BY id FOR SHARE""",a=a,b=b)
        if len(orgs)!=2: fail('Партнёрство возможно только между двумя ВУЗами',422)
        existing=row(db,"SELECT first_id FROM dorm_booking.university_partnerships WHERE first_id=:a AND second_id=:b FOR UPDATE",a=a,b=b)
        if body.active:
            if any(o['status']!='ACTIVE' or o['platform_blocked_at'] is not None for o in orgs): fail('Один из ВУЗов отключён',409)
            if not existing:
                db.execute(text("INSERT INTO dorm_booking.university_partnerships(first_id,second_id,created_by) VALUES(:a,:b,:actor)"),dict(a=a,b=b,actor=u['id']))
        elif existing:
            if scalar(db,"SELECT EXISTS(SELECT 1 FROM dorm_booking.university_bed_transfers WHERE partnership_first_id=:a AND partnership_second_id=:b)",a=a,b=b):
                fail('Сначала верните все переданные места с учётом бронирований',409)
            db.execute(text("DELETE FROM dorm_booking.university_transfer_booking_pauses WHERE (owner_id=:a AND recipient_id=:b) OR (owner_id=:b AND recipient_id=:a)"),dict(a=a,b=b))
            db.execute(text("DELETE FROM dorm_booking.university_partnerships WHERE first_id=:a AND second_id=:b"),dict(a=a,b=b))
        if bool(existing)!=body.active:
            for org in (a,b):
                log(db,u,'UNIVERSITY_PARTNERSHIP_CHANGED','organizations',b if org==a else a,
                    'Партнёрство назначено' if body.active else 'Партнёрство прекращено',{'first_id':a,'second_id':b,'active':body.active},org_id=org)
        db.commit()
        return {'ok':True,'active':body.active}
    except HTTPException:
        db.rollback();raise
    except SQLAlchemyError as e:
        db.rollback();raise wrap_db_error(e)


class PartnershipAction(BaseModel):
    action: str
    reason: Optional[str] = Field(default=None, max_length=2000)


def partnership_transition(db, u, invitation_id, body, platform=False, *, commit=True):
    if platform:
        roles(u, 'PLATFORM_ADMIN')
    else:
        org_admin(u)
        if u.get('platform_support_mode'): fail('В режиме поддержки изменение партнёрства недоступно', 403)
    reason = (body.reason or '').strip() or None
    transitions = {'approve': ('REQUESTED','ACCEPTED'), 'reject': ('REQUESTED','DECLINED'),
                   'block': ('ACCEPTED','BLOCKED'), 'restore': ('BLOCKED','ACCEPTED'), 'resume': ('BOOKING_PAUSED','ACCEPTED')}
    if body.action == 'terminate':
        allowed = ('ACCEPTED','BOOKING_PAUSED','BLOCKED','PENDING','REQUESTED') if platform else ('ACCEPTED','BOOKING_PAUSED','BLOCKED')
        target = 'TERMINATED'
    elif platform and body.action in transitions:
        previous, target = transitions[body.action]; allowed = (previous,'BOOKING_PAUSED') if body.action=='block' else (previous,)
    else:
        fail('Действие недоступно', 403)
    if target == 'DECLINED' and not reason: fail('Укажите причину отказа', 422)
    try:
        record = row(db, """SELECT m.id,m.status,m.reason,m.responded_by,m.responded_at,m.university_id,
            pa.host_organization_id, (home.status='ACTIVE' AND home.platform_blocked_at IS NULL
              AND host.status='ACTIVE' AND host.platform_blocked_at IS NULL) AS available
          FROM dorm_booking.partner_invitations m JOIN dorm_booking.partner_applications pa ON pa.id=m.application_id
          JOIN dorm_booking.organizations home ON home.id=m.university_id AND home.organization_type='UNIVERSITY'
          JOIN dorm_booking.organizations host ON host.id=pa.host_organization_id AND host.organization_type='APARTMENT_OPERATOR'
          WHERE m.id=:id AND pa.status='APPROVED' AND pa.host_removed_at IS NULL
            AND (:platform OR m.university_id=:org OR pa.host_organization_id=:org) FOR UPDATE OF m""",
          id=invitation_id, platform=platform, org=u.get('organization_id'))
        if not record: fail('Партнёрство не найдено', 404)
        if record['status'] not in allowed: fail('Статус изменился. Обновите страницу.', 409)
        if target == 'ACCEPTED' and not record['available']: fail('Одна из организаций отключена', 409)
        db.execute(text("""UPDATE dorm_booking.partner_invitations SET status=:status,reason=:reason,
          responded_by=:actor,responded_at=now() WHERE id=:id"""),
          dict(status=target,reason=reason,actor=u['id'],id=invitation_id))
        log(db,u,'PARTNERSHIP_STATUS_CHANGED','partner_invitations',invitation_id,'Изменение партнёрства',
            {'from':record['status'],'to':target,'reason':reason,'previous_reason':record['reason'],'previous_responded_by':record['responded_by'],
             'previous_responded_at':str(record['responded_at']) if record['responded_at'] else None,
             'university_id':record['university_id'],'partner_id':record['host_organization_id']})
        if commit: db.commit()
        return {'status':target}
    except SQLAlchemyError as exc:
        db.rollback(); raise wrap_db_error(exc)


@app.post('/api/platform/partners/{invitation_id}/action')
def platform_partnership_action(invitation_id:int, body:PartnershipAction, db:Session=Depends(db_session),u:dict=Depends(current_user)):
    return partnership_transition(db,u,invitation_id,body,platform=True)


class BulkPartnershipAction(BaseModel):
    invitation_ids: list[int] = Field(min_length=1, max_length=1000)
    target_status: str
    reason: Optional[str] = Field(default=None, max_length=2000)


@app.post('/api/platform/partners/bulk-action')
def platform_partnership_bulk_action(body:BulkPartnershipAction, db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u, 'PLATFORM_ADMIN')
    transitions = {'ACCEPTED': {'REQUESTED':'approve', 'BLOCKED':'restore', 'BOOKING_PAUSED':'resume'},
                   'BLOCKED': {'ACCEPTED':'block','BOOKING_PAUSED':'block'}, 'DECLINED': {'REQUESTED':'reject'},
                   'TERMINATED': {state:'terminate' for state in ('ACCEPTED','BOOKING_PAUSED','BLOCKED','PENDING','REQUESTED')}}
    if body.target_status not in transitions: fail('Недопустимый целевой статус',422)
    if body.target_status == 'DECLINED' and not (body.reason or '').strip(): fail('Укажите причину отказа',422)
    ids=sorted(set(body.invitation_ids))
    try:
        for mid in ids:
            current=row(db,"""SELECT status FROM dorm_booking.partner_invitations WHERE id=:id FOR UPDATE""",id=mid)
            action=transitions[body.target_status].get(current['status']) if current else None
            if not action: fail(f'Связь №{mid}: статус изменился или действие недоступно. Обновите матрицу.',409)
            partnership_transition(db,u,mid,PartnershipAction(action=action,reason=body.reason),platform=True,commit=False)
        db.commit()
        return {'updated':len(ids),'status':body.target_status}
    except HTTPException:
        db.rollback(); raise
    except SQLAlchemyError as exc:
        db.rollback(); raise wrap_db_error(exc)


class MatrixPartnershipPair(BaseModel):
    university_id: int = Field(gt=0)
    partner_id: int = Field(gt=0)
    expected_status: str = 'NONE'


class MatrixPartnershipAction(BaseModel):
    pairs: list[MatrixPartnershipPair] = Field(min_length=1, max_length=1000)
    target_status: str
    reason: Optional[str] = Field(default=None, max_length=2000)
    message: Optional[str] = Field(default=None, max_length=4000)


@app.post('/api/platform/partners/matrix-action')
def platform_matrix_partnership_action(body:MatrixPartnershipAction, db:Session=Depends(db_session),u:dict=Depends(current_user)):
    """Explicit platform decision for any existing university/operator pair.

    A letter is an actual PENDING invitation; direct activation is a separate,
    audited administrative decision. The existing application and contract stay intact.
    """
    roles(u,'PLATFORM_ADMIN')
    valid={'PENDING','ACCEPTED','DECLINED','REQUESTED','BLOCKED','TERMINATED','BOOKING_PAUSED'}
    target=body.target_status
    if target not in valid-{'BOOKING_PAUSED'}: fail('Недопустимый целевой статус',422)
    reason=(body.reason or '').strip() or None
    letter=(body.message or '').strip() or None
    if target=='DECLINED' and not reason: fail('Укажите причину отказа',422)
    if target=='PENDING' and not letter: fail('Введите текст приглашения',422)
    if target!='PENDING' and letter: fail('Письмо отправляется только со статусом ожидания ответа',422)
    pairs={}
    for pair in body.pairs:
        key=(pair.partner_id,pair.university_id)
        if pair.expected_status not in valid|{'NONE'}: fail('Недопустимый исходный статус',422)
        if key in pairs and pairs[key]!=pair.expected_status: fail('Повторяющаяся связь с разными статусами',422)
        pairs[key]=pair.expected_status
    try:
        # Lock organization rows in one global order, including operators with no application.
        ids=sorted({x for key in pairs for x in key})
        orgs={r['id']:r for r in rows(db,"""SELECT id,name,short_name,organization_type,status,platform_blocked_at,
          city,contact_email,contact_phone,website_url,description FROM dorm_booking.organizations
          WHERE id=ANY(:ids) ORDER BY id FOR UPDATE""",ids=ids)}
        apps={}; updated=0; sent=0
        for (partner_id,university_id),expected in sorted(pairs.items()):
            host=orgs.get(partner_id); home=orgs.get(university_id)
            if not host or not home or host['organization_type']!='APARTMENT_OPERATOR' or home['organization_type']!='UNIVERSITY':
                fail(f'Некорректная пара организаций {university_id} / {partner_id}',422)
            if target in ('ACCEPTED','PENDING','REQUESTED') and any(o['status']!='ACTIVE' or o['platform_blocked_at'] for o in (host,home)):
                fail(f'{home["short_name"]} — {host["short_name"]}: одна из организаций отключена',409)
            if partner_id not in apps:
                app_row=row(db,"""SELECT id,status,host_removed_at FROM dorm_booking.partner_applications
                  WHERE host_organization_id=:host FOR UPDATE""",host=partner_id)
                if app_row and (app_row['status']!='APPROVED' or app_row.get('host_removed_at')):
                    fail(f'{host["short_name"]}: существующая анкета не одобрена',409)
                if not app_row:
                    if expected!='NONE': fail('Матрица изменилась. Обновите страницу.',409)
                    app_id=scalar(db,"""INSERT INTO dorm_booking.partner_applications
                      (organization_name,city,contact_email,contact_phone,website_url,description,
                       status,host_organization_id,reviewed_by,reviewed_at,review_note)
                      VALUES(:name,:city,:email,:phone,:website,:description,'APPROVED',:host,:actor,now(),
                        'Оператор подключён администратором платформы из матрицы') RETURNING id""",
                      name=host['name'],city=host.get('city'),email=host.get('contact_email'),phone=host.get('contact_phone'),
                      website=host.get('website_url'),description=host.get('description'),host=partner_id,actor=u['id'])
                    log(db,u,'PARTNER_OPERATOR_REGISTERED','partner_applications',app_id,'Подключение существующего оператора из матрицы',{'partner_id':partner_id})
                else: app_id=app_row['id']
                apps[partner_id]=app_id
            app_id=apps[partner_id]
            current=row(db,"""SELECT id,status,reason,message,responded_by,responded_at,sent_by,sent_at
              FROM dorm_booking.partner_invitations WHERE application_id=:app AND university_id=:org FOR UPDATE""",app=app_id,org=university_id)
            previous=current['status'] if current else 'NONE'
            if previous!=expected: fail(f'{home["short_name"]} — {host["short_name"]}: статус изменился. Обновите матрицу.',409)
            if previous==target and target!='PENDING': continue
            waiting=target in ('PENDING','REQUESTED')
            decision_reason=None if waiting else reason
            responder=None if waiting else u['id']
            new_message=letter if target=='PENDING' else (current['message'] if current else 'Статус назначен администратором платформы.')
            params=dict(app=app_id,org=university_id,status=target,reason=decision_reason,responder=responder,actor=u['id'],message=new_message,waiting=waiting,send=target=='PENDING')
            if current:
                mid=current['id']
                db.execute(text("""UPDATE dorm_booking.partner_invitations SET status=:status,reason=:reason,
                  responded_by=:responder,responded_at=CASE WHEN :waiting THEN NULL ELSE now() END,
                  message=:message,sent_by=CASE WHEN :send THEN :actor ELSE sent_by END,
                  sent_at=CASE WHEN :send THEN now() ELSE sent_at END WHERE id=:id"""),{**params,'id':mid})
            else:
                mid=scalar(db,"""INSERT INTO dorm_booking.partner_invitations
                  (application_id,university_id,message,sent_by,status,reason,responded_by,responded_at)
                  VALUES(:app,:org,:message,:actor,:status,:reason,:responder,CASE WHEN :waiting THEN NULL ELSE now() END)
                  RETURNING id""",**params)
            log(db,u,'PARTNERSHIP_STATUS_CHANGED','partner_invitations',mid,'Решение администратора платформы из матрицы',
                {'from':previous,'to':target,'university_id':university_id,'partner_id':partner_id,'reason':reason,
                 'invitation_sent':target=='PENDING','previous_message':current['message'] if current else None,
                 'previous_reason':current['reason'] if current else None,
                 'previous_responded_by':current['responded_by'] if current else None,
                 'previous_responded_at':str(current['responded_at']) if current and current['responded_at'] else None})
            updated+=1; sent+=int(target=='PENDING')
        db.commit()
        return {'updated':updated,'sent':sent,'status':target}
    except HTTPException:
        db.rollback(); raise
    except SQLAlchemyError as exc:
        db.rollback(); raise wrap_db_error(exc)


@app.post('/api/admin/partners/{invitation_id}/action')
def admin_partnership_action(invitation_id:int, body:PartnershipAction, db:Session=Depends(db_session),u:dict=Depends(current_user)):
    return partnership_transition(db,u,invitation_id,body)


class PartnerBookingPauseIn(BaseModel):
    paused: bool


@app.post('/api/admin/partners/{invitation_id}/booking-pause')
def admin_partner_booking_pause(invitation_id: int, body: PartnerBookingPauseIn,
                                db: Session = Depends(db_session), u: dict = Depends(current_user)):
    oid = university_admin(db, u)
    if u.get('platform_support_mode'):
        fail('Изменение доступности в режиме поддержки запрещено', 403)
    try:
        record = row(db, """SELECT m.id,m.status FROM dorm_booking.partner_invitations m
          JOIN dorm_booking.partner_applications pa ON pa.id=m.application_id
          WHERE m.id=:id AND m.university_id=:org AND m.status IN ('ACCEPTED','BOOKING_PAUSED')
            AND pa.status='APPROVED' AND pa.host_removed_at IS NULL FOR UPDATE OF m""", id=invitation_id, org=oid)
        if not record:
            fail('Действующее партнёрство не найдено', 404)
        target = 'BOOKING_PAUSED' if body.paused else 'ACCEPTED'
        if record['status'] != target:
            db.execute(text('UPDATE dorm_booking.partner_invitations SET status=:status WHERE id=:id'),
                       {'id': invitation_id, 'status': target})
            log(db, u, 'PARTNER_BOOKING_PAUSED' if body.paused else 'PARTNER_BOOKING_RESUMED',
                'partner_invitations', invitation_id, details={'from': record['status'], 'to': target})
        db.commit()
        return {'ok': True, 'status': target}
    except HTTPException:
        db.rollback(); raise
    except SQLAlchemyError as exc:
        db.rollback(); raise wrap_db_error(exc)


@app.post('/api/admin/partners/{partner_id}/request')
def request_partnership(partner_id:int, db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=university_admin(db,u)
    if u.get('platform_support_mode'): fail('Запрос должен направить администратор вуза',403)
    try:
        app_id=scalar(db,"""SELECT pa.id FROM dorm_booking.partner_applications pa
          JOIN dorm_booking.organizations host ON host.id=pa.host_organization_id
          JOIN dorm_booking.organizations home ON home.id=:org
          WHERE host.id=:partner AND pa.status='APPROVED' AND pa.host_removed_at IS NULL
            AND host.organization_type='APARTMENT_OPERATOR' AND home.organization_type='UNIVERSITY'
            AND host.status='ACTIVE' AND host.platform_blocked_at IS NULL
            AND home.status='ACTIVE' AND home.platform_blocked_at IS NULL FOR UPDATE OF pa""",org=oid,partner=partner_id)
        if not app_id: fail('Партнёр недоступен',404)
        previous=row(db,"""SELECT id,status,reason,responded_by,responded_at FROM dorm_booking.partner_invitations
          WHERE application_id=:app AND university_id=:org FOR UPDATE""",app=app_id,org=oid)
        if previous:
            if previous['status'] not in ('DECLINED','TERMINATED'): fail('Запрос уже направлен или партнёрство существует',409)
            mid=previous['id']
            db.execute(text("""UPDATE dorm_booking.partner_invitations SET status='REQUESTED',reason=NULL,
              responded_by=NULL,responded_at=NULL WHERE id=:id"""),dict(id=mid))
        else:
            fail('Для запроса повторного подключения необходимо существующее партнёрство',404)
        log(db,u,'PARTNERSHIP_REQUESTED','partner_invitations',mid,'Запрос на подключение',
            {'university_id':oid,'partner_id':partner_id,'from':previous['status'] if previous else 'NONE',
             'previous_reason':previous['reason'] if previous else None,
             'previous_responded_by':previous['responded_by'] if previous else None,
             'previous_responded_at':str(previous['responded_at']) if previous and previous['responded_at'] else None,'to':'REQUESTED'})
        db.commit(); return {'id':mid,'status':'REQUESTED'}
    except SQLAlchemyError as exc:
        db.rollback(); raise wrap_db_error(exc)


PARTNER_CONTRACT_MAX_BYTES = 10 * 1024 * 1024


def partner_contract_scope(db,u,invitation_id,write=False):
    roles(u,'ORG_ADMIN','PLATFORM_ADMIN')
    if write:
        university_admin(db,u)
        if u.get('platform_support_mode'): fail('В режиме поддержки изменение договора недоступно',403)
    scope = 'm.university_id=:org' if write else '(:platform OR m.university_id=:org OR pa.host_organization_id=:org)'
    # Never expose contract bytes in list endpoints, only in the authenticated download route.
    projection = 'm.id,m.status,m.contract_filename' if write else 'm.contract_filename,m.contract_pdf'
    record=row(db,f"""SELECT {projection} FROM dorm_booking.partner_invitations m
      JOIN dorm_booking.partner_applications pa ON pa.id=m.application_id
      WHERE m.id=:id AND m.university_id IS NOT NULL AND pa.host_organization_id IS NOT NULL
        AND pa.status='APPROVED' AND pa.host_removed_at IS NULL AND {scope}
      {'FOR UPDATE OF m' if write else ''}""",id=invitation_id,org=u.get('organization_id'),platform=u['role']=='PLATFORM_ADMIN')
    if not record: fail('Партнёрство не найдено',404)
    return record


@app.post('/api/admin/partners/{invitation_id}/contract')
async def save_partner_contract(invitation_id:int, commission_percent:str=Form(''), file:Optional[UploadFile]=File(None),
    db:Session=Depends(db_session),u:dict=Depends(current_user)):
    # Percentage is informational; no changes to tariffs or payment processing.
    university_admin(db,u)
    if u.get('platform_support_mode'): fail('В режиме поддержки изменение договора недоступно',403)
    value=commission_percent.strip().replace(',','.')
    if value and (not re.fullmatch(r'\d{1,3}(?:\.\d{1,2})?',value) or not Decimal(0)<=Decimal(value)<=Decimal(100)):
        fail('Укажите процент от 0 до 100 (не более двух знаков после запятой)',422)
    percent=Decimal(value) if value else None
    try:
        record=partner_contract_scope(db,u,invitation_id,write=True)
        if record['status'] not in ('ACCEPTED','BOOKING_PAUSED','BLOCKED'): fail('Изменение договора доступно только для действующего или заблокированного партнёрства',409)
        payload=None; filename=None
        if file is not None:
            filename=re.sub(r'[\x00-\x1f\x7f]', '', (file.filename or '').replace('\\','/').rsplit('/',1)[-1])
            if not filename.lower().endswith('.pdf') or not filename[:-4].strip() or len(filename)>255: fail('Выберите PDF-файл',422)
            payload=await file.read(PARTNER_CONTRACT_MAX_BYTES+1)
            if len(payload)>PARTNER_CONTRACT_MAX_BYTES: fail('Максимальный размер договора — 10 МБ',413)
            if not payload.startswith(b'%PDF-') or not payload.rstrip().endswith(b'%%EOF'): fail('Файл не похож на корректный PDF',422)
        db.execute(text("""UPDATE dorm_booking.partner_invitations SET commission_percent=:percent,
          contract_filename=COALESCE(:filename,contract_filename),contract_pdf=COALESCE(:payload,contract_pdf),
          contract_updated_at=now() WHERE id=:id"""),dict(percent=percent,filename=filename,payload=payload,id=invitation_id))
        log(db,u,'PARTNERSHIP_CONTRACT_SAVED','partner_invitations',invitation_id,'Условия договора сохранены',
            {'commission_percent':str(percent) if percent is not None else None,'filename':filename})
        db.commit(); return {'ok':True}
    except SQLAlchemyError as exc:
        db.rollback(); raise wrap_db_error(exc)
    finally:
        if file is not None: await file.close()


@app.get('/api/partners/{invitation_id}/contract')
def download_partner_contract(invitation_id:int, db:Session=Depends(db_session),u:dict=Depends(current_user)):
    record=partner_contract_scope(db,u,invitation_id)
    if record['contract_pdf'] is None: fail('Договор не загружен',404)
    from urllib.parse import quote
    return Response(content=bytes(record['contract_pdf']),media_type='application/pdf',headers={
        'Content-Disposition':"attachment; filename*=UTF-8''"+quote(record['contract_filename'],safe=''),
        'Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff','Vary':'Cookie'})


# Read-only administrative calculations. The same scope/period rules as
# scope_resident_gender() (v8.28), but evaluate each physical room/block once.
# scoped_beds is supplied by the caller and contains only authorized bed IDs.
ADMIN_RESIDENT_GENDER_CTES = """
 gender_scopes AS MATERIALIZED (
    SELECT DISTINCT (r.block_id IS NOT NULL) AS is_block,
           COALESCE(r.block_id,r.id) AS scope_id
    FROM scoped_beds s JOIN dorm_booking.beds b ON b.id=s.bed_id
    JOIN dorm_booking.rooms r ON r.id=b.room_id
 ), gender_scope_rooms AS MATERIALIZED (
    SELECT r.id,g.is_block,g.scope_id FROM gender_scopes g
    JOIN dorm_booking.rooms r ON r.block_id=g.scope_id WHERE g.is_block
    UNION ALL
    SELECT scope_id,is_block,scope_id FROM gender_scopes WHERE NOT is_block
 ), resident_gender AS MATERIALIZED (
    SELECT r.is_block,r.scope_id,
      CASE WHEN count(DISTINCT u.gender) FILTER(WHERE u.gender IN ('MALE','FEMALE'))>1 THEN 'CONFLICT'
           ELSE COALESCE(min(u.gender) FILTER(WHERE u.gender IN ('MALE','FEMALE')),'ANY') END AS policy
    FROM gender_scope_rooms r JOIN dorm_booking.beds b ON b.room_id=r.id
    JOIN dorm_booking.bed_periods bp ON bp.bed_id=b.id
    LEFT JOIN dorm_booking.bookings bk ON bk.bed_period_id=bp.id AND bk.status IN ('PENDING_ADMIN','CONFIRMED')
    JOIN dorm_booking.users u ON u.id=COALESCE(bk.person_user_id,bp.existing_user_id)
    WHERE bp.status='ACTIVE' AND bp.check_out_date>(now() AT TIME ZONE 'Europe/Moscow')::date
      AND ((bp.period_type='BOOKING' AND bk.id IS NOT NULL) OR bp.period_type='EXISTING_OCCUPANCY')
    GROUP BY r.is_block,r.scope_id
 )"""
ADMIN_EFFECTIVE_BED_GENDER_SQL = """dorm_booking.combined_gender_policy(
    ARRAY[bu.gender_policy,f.gender_policy,bl.gender_policy,r.gender_policy,
          b.gender_policy,COALESCE(rg.policy,'ANY')]::varchar[])"""

# Preserve the eligibility rules of available_now_beds (v6.26); do not
# repeatedly expand that view (and its per-bed nested gender function).
ADMIN_BUILDING_METRICS_SQL = f"""WITH scoped_beds AS MATERIALIZED (
    SELECT id AS bed_id FROM dorm_booking.beds WHERE organization_id=:org
), {ADMIN_RESIDENT_GENDER_CTES},
occupied_now AS MATERIALIZED (
    SELECT bp.bed_id,
      bool_or(bp.check_out_date>CURRENT_DATE AND
        (bp.period_type='EXISTING_OCCUPANCY' OR (bk.status='CONFIRMED' AND bk.actual_check_in_at IS NOT NULL))) AS occupied_legacy,
      bool_or(bp.check_out_date>(now() AT TIME ZONE 'Europe/Moscow')::date) AS occupied_moscow
    FROM scoped_beds s JOIN dorm_booking.bed_periods bp ON bp.bed_id=s.bed_id
    LEFT JOIN dorm_booking.bookings bk ON bk.bed_period_id=bp.id
    WHERE bp.status='ACTIVE' AND bp.check_in_date<=(now() AT TIME ZONE 'Europe/Moscow')::date
      AND bp.check_out_date>LEAST(CURRENT_DATE,(now() AT TIME ZONE 'Europe/Moscow')::date)
    GROUP BY bp.bed_id
), bed_metrics AS (
    SELECT r.building_id,
      count(*) FILTER(WHERE b.status<>'ARCHIVED')::int AS total_beds,
      count(*) FILTER(WHERE b.status='ACTIVE')::int AS published_beds,
      count(*) FILTER(WHERE occ.occupied_legacy)::int AS occupied_beds,
      count(*) FILTER(WHERE b.status='ACTIVE' AND r.status='ACTIVE' AND f.status='ACTIVE'
        AND bu.status='ACTIVE' AND o.status='ACTIVE' AND o.platform_blocked_at IS NULL
        AND cc.is_active AND (bl.id IS NULL OR bl.status='ACTIVE')
        AND {ADMIN_EFFECTIVE_BED_GENDER_SQL}<>'CONFLICT'
        AND EXISTS(SELECT 1 FROM dorm_booking.booking_fee_policies fp WHERE fp.organization_id=o.id)
        AND EXISTS(SELECT 1 FROM dorm_booking.bed_tariff_links l
          JOIN dorm_booking.tariffs t ON t.id=l.tariff_id
          WHERE l.bed_id=b.id AND l.organization_id=b.organization_id
            AND t.organization_id=o.id AND t.building_id=bu.id
            AND t.comfort_category_id=r.comfort_category_id AND t.room_capacity=r.capacity AND t.status='ACTIVE')
        AND NOT COALESCE(occ.occupied_moscow,false))::int AS free_beds
    FROM scoped_beds s JOIN dorm_booking.beds b ON b.id=s.bed_id
    JOIN dorm_booking.rooms r ON r.id=b.room_id
    JOIN dorm_booking.floors f ON f.id=r.floor_id
    JOIN dorm_booking.buildings bu ON bu.id=r.building_id
    JOIN dorm_booking.organizations o ON o.id=b.organization_id
    LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id
    LEFT JOIN dorm_booking.comfort_categories cc ON cc.id=r.comfort_category_id
    LEFT JOIN resident_gender rg ON rg.is_block=(r.block_id IS NOT NULL) AND rg.scope_id=COALESCE(r.block_id,r.id)
    LEFT JOIN occupied_now occ ON occ.bed_id=b.id
    GROUP BY r.building_id
)
SELECT b.id,b.name,o.city AS city,b.address,b.district,b.status,b.allow_guests,b.building_layout,b.settlement_category,
    COALESCE(m.total_beds,0) AS total_beds,COALESCE(m.published_beds,0) AS published_beds,
    COALESCE(m.occupied_beds,0) AS occupied_beds,COALESCE(m.free_beds,0) AS free_beds,
    (SELECT count(*)::integer FROM dorm_booking.quota_pools pool
     WHERE pool.building_id=b.id AND pool.status='ACTIVE') AS active_pools,
    (SELECT CASE WHEN m.relative_path LIKE '/media/%' OR m.relative_path LIKE '/api/media/s3/%' THEN m.relative_path
            ELSE '/media/' || ltrim(m.relative_path,'/') END
     FROM dorm_booking.media_files m WHERE m.building_id=b.id
     ORDER BY m.is_primary DESC,m.sort_order,m.id LIMIT 1) AS photo_url
FROM dorm_booking.buildings b JOIN dorm_booking.organizations o ON o.id=b.organization_id
LEFT JOIN bed_metrics m ON m.building_id=b.id WHERE b.organization_id=:org ORDER BY b.id"""


@app.get('/api/admin/dashboard')
def admin_dashboard(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    buildings=rows(db,ADMIN_BUILDING_METRICS_SQL,org=oid)
    stats=row(db,"""SELECT
      (SELECT count(*) FROM dorm_booking.buildings WHERE organization_id=:org)::INTEGER AS buildings,
      (SELECT count(*) FROM dorm_booking.beds WHERE organization_id=:org AND status<>'ARCHIVED')::INTEGER AS beds,
      (SELECT count(*) FROM dorm_booking.beds WHERE organization_id=:org AND status='ACTIVE')::INTEGER AS published,
      (SELECT coalesce(sum(currently_free_quantity),0) FROM dorm_booking.available_now_quota_pools WHERE organization_id=:org)::INTEGER AS free_quota,
      (SELECT count(DISTINCT (bundle_id IS NOT NULL, COALESCE(bundle_id,id))) FROM dorm_booking.bookings WHERE management_organization_id=:org AND status='PENDING_ADMIN')::INTEGER AS pending,
      (SELECT count(DISTINCT (bundle_id IS NOT NULL, COALESCE(bundle_id,id))) FROM dorm_booking.bookings WHERE management_organization_id=:org AND status='CONFIRMED')::INTEGER AS confirmed,
      (SELECT count(*) FROM dorm_booking.quota_pools WHERE organization_id=:org AND status='ACTIVE')::INTEGER AS quota_pools,
      (SELECT count(*) FROM dorm_booking.guest_accesses WHERE host_organization_id=:org
         AND status IN ('WAITING_STUDENT','WAITING_ADMIN'))::INTEGER AS guest_requests""",org=oid)
    stats['free_exact']=sum(b['free_beds'] for b in buildings)
    return {'stats':stats,'buildings':buildings}


@app.get('/api/admin/buildings/{building_id}/rooms')
def admin_building_rooms(building_id:int,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    if not row(db,'SELECT id FROM dorm_booking.buildings WHERE id=:id AND organization_id=:org',
               id=building_id,org=oid):
        fail('Общежитие не найдено',404)
    return rows(db,'''SELECT r.id,r.room_number,f.floor_number
         FROM dorm_booking.rooms r JOIN dorm_booking.floors f ON f.id=r.floor_id
         WHERE r.building_id=:building AND r.organization_id=:org
         ORDER BY f.floor_number,r.room_number,r.id''',building=building_id,org=oid)


@app.get('/api/admin/buildings/{building_id}/beds')
def admin_building_beds(building_id: int, db: Session = Depends(db_session),
                        u: dict = Depends(current_user)):
    org_id = org_admin(u)
    return rows(db, """SELECT b.id, b.bed_number, r.room_number, f.floor_number,
          b.status FROM dorm_booking.beds b
          JOIN dorm_booking.rooms r ON r.id=b.room_id
          JOIN dorm_booking.floors f ON f.id=r.floor_id
          WHERE r.building_id=:building AND b.organization_id=:org
          AND b.status<>'ARCHIVED'
          ORDER BY f.floor_number, r.room_number, b.bed_number""",
          building=building_id, org=org_id)


@app.get('/api/admin/blocks')
def admin_blocks(building_id: Optional[int] = None, floor_id: Optional[int] = None,
                 db: Session = Depends(db_session), u: dict = Depends(current_user)):
    """All persisted blocks in the tenant, for the room editor; no inferred blocks."""
    oid = org_admin(u)
    return rows(db, """SELECT bl.id,bl.code,bl.name,bl.gender_policy,bl.gender_policy_declared,dorm_booking.effective_block_gender_policy(bl.id) AS effective_gender_policy,bl.floor_id,bl.building_id,bl.status,
          f.floor_number,(SELECT count(*) FROM dorm_booking.rooms r WHERE r.block_id=bl.id)::INTEGER AS rooms_count
          FROM dorm_booking.blocks bl JOIN dorm_booking.floors f ON f.id=bl.floor_id
          WHERE bl.organization_id=:org
          AND (CAST(:building AS BIGINT) IS NULL OR bl.building_id=:building)
          AND (CAST(:floor AS BIGINT) IS NULL OR bl.floor_id=:floor)
          ORDER BY f.floor_number,bl.code,bl.id""",
          org=oid, building=building_id, floor=floor_id)


@app.get('/api/admin/floors/{floor_id}/rooms')
def admin_floor_rooms(floor_id: int, db: Session = Depends(db_session),
                      u: dict = Depends(current_user)):
    org_id = org_admin(u)
    floor = row(db, '''SELECT id FROM dorm_booking.floors
        WHERE id=:id AND organization_id=:org''', id=floor_id, org=org_id)
    if not floor:
        fail('Этаж не найден', 404)
    result = rows(db, '''SELECT id,room_number,capacity,status,block_id,gender_policy,gender_policy_declared,dorm_booking.effective_room_gender_policy(id) AS effective_gender_policy,
        comfort_category_id FROM dorm_booking.rooms
        WHERE floor_id=:floor AND organization_id=:org
        ORDER BY room_number,id''', floor=floor_id, org=org_id)
    return {'rooms':result}


@app.get('/api/admin/rooms/list')
def admin_room_list(db: Session = Depends(db_session),
                    u: dict = Depends(current_user)):
    org_id = org_admin(u)
    return rows(db, '''SELECT r.id,r.room_number,r.capacity,r.status,r.block_id,r.floor_id,r.building_id,r.comfort_category_id,
        bl.name AS block_name, f.floor_number,bu.name AS building_name
        FROM dorm_booking.rooms r
        JOIN dorm_booking.floors f ON f.id=r.floor_id
        JOIN dorm_booking.buildings bu ON bu.id=r.building_id
        LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id
        WHERE r.organization_id=:org
        ORDER BY bu.name,f.floor_number,bl.name NULLS FIRST,r.room_number''', org=org_id)


# Administrative occupancy is derived, never stored in beds.status (publication).
# All date boundaries use the organization's existing Moscow calendar and [start, end).
BED_OCCUPANCY_LABELS = {
    'FREE': 'Свободно', 'APPLICATION': 'Заявка', 'RESERVED': 'Бронь',
    'OCCUPIED': 'Занято', 'POOL': 'В пуле', 'UNAVAILABLE': 'Недоступно', 'ARCHIVED': 'Архивировано',
}
BED_OCCUPANCY_TODAY_SQL = "(now() AT TIME ZONE 'Europe/Moscow')::date"
BED_OCCUPANCY_STATUS_SQL = f"""CASE WHEN b.status='ARCHIVED' THEN 'ARCHIVED' ELSE CASE COALESCE((
    SELECT MIN(CASE
        WHEN bp.period_type='EXISTING_OCCUPANCY' AND bp.check_in_date<={BED_OCCUPANCY_TODAY_SQL} THEN 1
        WHEN bp.period_type='BOOKING' AND bk.status='CONFIRMED'
            AND bk.actual_check_in_at IS NOT NULL AND bp.check_in_date<={BED_OCCUPANCY_TODAY_SQL} THEN 1
        WHEN bp.period_type='MAINTENANCE' AND bp.check_in_date<={BED_OCCUPANCY_TODAY_SQL} THEN 2
        WHEN bp.period_type='BOOKING' AND bk.status='PENDING_ADMIN' THEN 3
        WHEN bp.period_type='BOOKING' AND bk.status='CONFIRMED' THEN 4
        WHEN bp.period_type='EXISTING_OCCUPANCY' THEN 4
        WHEN bp.period_type='BOOKING' AND bk.id IS NULL THEN 2
        ELSE NULL END)
    FROM dorm_booking.bed_periods bp
    LEFT JOIN dorm_booking.bookings bk ON bk.bed_period_id=bp.id
        AND bk.organization_id=bp.organization_id
    WHERE bp.bed_id=b.id AND bp.organization_id=b.organization_id
        AND bp.status='ACTIVE' AND bp.check_out_date>{BED_OCCUPANCY_TODAY_SQL}
), 5)
    WHEN 1 THEN 'OCCUPIED'
    WHEN 2 THEN 'UNAVAILABLE'
    WHEN 3 THEN 'APPLICATION'
    WHEN 4 THEN 'RESERVED'
    ELSE CASE
        WHEN EXISTS (SELECT 1 FROM dorm_booking.gpb_active_bed_holds h
            WHERE h.bed_id=b.id AND h.check_out>{BED_OCCUPANCY_TODAY_SQL}) THEN 'RESERVED'
        WHEN EXISTS (SELECT 1 FROM dorm_booking.quota_pool_beds pb
            WHERE pb.bed_id=b.id AND pb.organization_id=b.organization_id) THEN 'POOL'
        ELSE 'FREE' END
END END"""


# Aggregate periods and tariff links once per organization, rather than evaluating
# correlated subqueries for every bed. Keep all date/status semantics of the export.
INVENTORY_PHYSICAL_SQL = f"""WITH scoped_beds AS MATERIALIZED (
    SELECT id AS bed_id FROM dorm_booking.beds WHERE organization_id=:o
    UNION ALL SELECT bed_id FROM dorm_booking.university_bed_transfers WHERE recipient_id=:o
), period_state AS (
    SELECT bp.bed_id,
      MIN(CASE
        WHEN bp.period_type='EXISTING_OCCUPANCY' AND bp.check_in_date<={BED_OCCUPANCY_TODAY_SQL} THEN 1
        WHEN bp.period_type='BOOKING' AND bk.status='CONFIRMED'
            AND bk.actual_check_in_at IS NOT NULL AND bp.check_in_date<={BED_OCCUPANCY_TODAY_SQL} THEN 1
        WHEN bp.period_type='MAINTENANCE' AND bp.check_in_date<={BED_OCCUPANCY_TODAY_SQL} THEN 2
        WHEN bp.period_type='BOOKING' AND bk.status='PENDING_ADMIN' THEN 3
        WHEN bp.period_type='BOOKING' AND bk.status='CONFIRMED' THEN 4
        WHEN bp.period_type='EXISTING_OCCUPANCY' THEN 4
        WHEN bp.period_type='BOOKING' AND bk.id IS NULL THEN 2
        ELSE NULL END) AS priority,
      COUNT(*) FILTER (WHERE bp.check_in_date<={BED_OCCUPANCY_TODAY_SQL})>0 AS occupied,
      TRUE AS future_occupied
    FROM scoped_beds scoped JOIN dorm_booking.bed_periods bp ON bp.bed_id=scoped.bed_id
    LEFT JOIN dorm_booking.bookings bk ON bk.bed_period_id=bp.id
      AND bk.organization_id=bp.organization_id
    WHERE bp.status='ACTIVE' 
      AND bp.check_out_date>{BED_OCCUPANCY_TODAY_SQL}
    GROUP BY bp.bed_id
), checkout_state AS MATERIALIZED (
    SELECT DISTINCT h.bed_id FROM dorm_booking.gpb_active_bed_holds h
    JOIN scoped_beds scoped ON scoped.bed_id=h.bed_id
    WHERE h.check_out>{BED_OCCUPANCY_TODAY_SQL}
), tariff_state AS (
    SELECT link.bed_id,
      jsonb_agg(jsonb_build_object('id',lt.id,'tariff_number',lt.tariff_number,
        'amount',lt.amount,'billing_unit',lt.billing_unit,
        'occupant_category',lt.occupant_category,'citizenship_category',lt.citizenship_category,
        'season_id',lt.season_id,'status',lt.status) ORDER BY lt.tariff_number) AS tariff_links,
      COUNT(*) FILTER (WHERE lt.status='ACTIVE')>0 AS has_active_tariff
    FROM scoped_beds scoped JOIN dorm_booking.bed_tariff_links link ON link.bed_id=scoped.bed_id
    JOIN dorm_booking.tariffs lt ON lt.id=link.tariff_id AND lt.organization_id=link.organization_id
    GROUP BY link.bed_id
)
SELECT b.id,b.bed_number,b.status,b.gender_policy AS bed_gender_policy,b.gender_policy_declared,
    b.tariff_id, COALESCE(ts.tariff_links,'[]'::jsonb) AS tariff_links,
    t.tariff_number,t.amount AS tariff_amount,t.billing_unit AS tariff_unit,
    t.occupant_category AS tariff_occupant_category,
    t.citizenship_category AS tariff_citizenship_category,t.season_id AS tariff_season_id,
    t.status AS tariff_status,r.room_number,r.id AS room_id,
    r.capacity,r.status AS room_status,r.comfort_category_id,
    r.block_id,bl.name AS block_name,
    f.status AS floor_status,bu.status AS building_status,bl.status AS block_status,
    dorm_booking.effective_bed_gender_policy(b.id) AS effective_gender_policy,
    pb.pool_id,f.floor_number,bu.name AS building_name,bu.id AS building_id,c.name AS category_name,
    b.gender_policy AS gender_policy, transfer.recipient_id AS transfer_recipient_id,
    transfer_recipient.short_name AS transfer_recipient_name,
    b.organization_id AS owner_organization_id, owner_org.short_name AS owner_organization_name,
    (b.organization_id<>:o) AS transfer_read_only,
    CASE WHEN b.status='ARCHIVED' THEN 'ARCHIVED' ELSE CASE COALESCE(ps.priority,5)
      WHEN 1 THEN 'OCCUPIED' WHEN 2 THEN 'UNAVAILABLE'
      WHEN 3 THEN 'APPLICATION' WHEN 4 THEN 'RESERVED'
      ELSE CASE WHEN checkout.bed_id IS NOT NULL THEN 'RESERVED'
        WHEN pb.bed_id IS NOT NULL THEN 'POOL'
        ELSE 'FREE' END
    END END AS occupancy_status,
    COALESCE(ps.occupied,FALSE) AS occupied,
    (COALESCE(ps.future_occupied,FALSE) OR checkout.bed_id IS NOT NULL) AS future_occupied
FROM scoped_beds scoped JOIN dorm_booking.beds b ON b.id=scoped.bed_id JOIN dorm_booking.rooms r ON r.id=b.room_id
JOIN dorm_booking.buildings bu ON bu.id=r.building_id
JOIN dorm_booking.floors f ON f.id=r.floor_id
LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id
LEFT JOIN dorm_booking.comfort_categories c ON c.id=r.comfort_category_id
LEFT JOIN dorm_booking.tariffs t ON t.id=b.tariff_id AND t.organization_id=b.organization_id
LEFT JOIN period_state ps ON ps.bed_id=b.id
LEFT JOIN checkout_state checkout ON checkout.bed_id=b.id
LEFT JOIN tariff_state ts ON ts.bed_id=b.id
LEFT JOIN dorm_booking.quota_pool_beds pb ON pb.bed_id=b.id AND pb.organization_id=b.organization_id
LEFT JOIN dorm_booking.university_bed_transfers transfer ON transfer.bed_id=b.id
LEFT JOIN dorm_booking.organizations transfer_recipient ON transfer_recipient.id=transfer.recipient_id
JOIN dorm_booking.organizations owner_org ON owner_org.id=b.organization_id
WHERE b.organization_id=:o ORDER BY bu.name,f.floor_number,r.room_number,b.bed_number"""


def _onec_bed_registry_row(db: Session, organization_id: int, bed_id: int):
    query = admin_occupancy_sql(INVENTORY_PHYSICAL_SQL).replace(
        'SELECT id AS bed_id FROM dorm_booking.beds WHERE organization_id=:o\n    UNION ALL SELECT bed_id FROM dorm_booking.university_bed_transfers WHERE recipient_id=:o',
        'SELECT id AS bed_id FROM dorm_booking.beds WHERE organization_id=:o AND id=:bed',
    ).replace(
        'WHERE b.organization_id=:o ORDER BY',
        'WHERE b.organization_id=:o AND b.id=:bed ORDER BY',
    )
    return row(db, query, o=organization_id, bed=bed_id)


def _onec_booking_context(db: Session, booking_id: int, organization_id: int):
    return row(db, """SELECT bk.id,bk.application_number,bk.organization_id,bk.booking_mode,bk.status,
        bp.bed_id,sl.pool_id,qp.id AS quota_slot_period_id,
        COALESCE(bp.check_in_date,qp.check_in_date) AS check_in_date,
        COALESCE(bp.check_out_date,qp.check_out_date) AS check_out_date
      FROM dorm_booking.bookings bk
      LEFT JOIN dorm_booking.bed_periods bp ON bp.id=bk.bed_period_id
      LEFT JOIN dorm_booking.quota_slot_periods qp ON qp.id=bk.quota_slot_period_id
      LEFT JOIN dorm_booking.quota_slots sl ON sl.id=qp.slot_id
      WHERE bk.id=:bid AND bk.organization_id=:org""", bid=booking_id, org=organization_id)


def _deliver_onec_system_event(event: dict):
    if not ONEC_EVENT_RECEIVER_URL or not ONEC_EVENT_RECEIVER_TOKEN:
        return
    if ONEC_CONNECTOR_ORGANIZATION_ID and int(event.get('organization_id') or 0) != ONEC_CONNECTOR_ORGANIZATION_ID:
        return
    body = json.dumps(event, ensure_ascii=False, separators=(',', ':'), default=str).encode('utf-8')
    request = urllib.request.Request(
        ONEC_EVENT_RECEIVER_URL, data=body, method='POST',
        headers={'Content-Type': 'application/json', 'X-OneC-System-Key': ONEC_EVENT_RECEIVER_TOKEN},
    )
    last_error = None
    for attempt in range(1, 4):
        try:
            with urllib.request.urlopen(request, timeout=ONEC_EVENT_RECEIVER_TIMEOUT) as response:
                if 200 <= response.status < 300:
                    return
                last_error = f'HTTP {response.status}'
        except urllib.error.HTTPError as exc:
            last_error = f'HTTP {exc.code}'
            exc.close()
            # Permanent validation/auth failures must not retry the same payload.
            if 400 <= exc.code < 500 and exc.code not in (408,429):
                break
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            last_error = type(exc).__name__
        if attempt < 3:
            time.sleep(0.2 * attempt)
    logger.warning('1C event delivery failed after %s attempt(s) (event_id=%s): %s; committed events remain in outbox', attempt, event.get('event_id'), last_error)


def _store_onec_system_event(db: Session, event: dict):
    """Transactional outbox: committed booking changes only, ordered per tenant."""
    org_id = int(event['organization_id'])
    if not ONEC_CONNECTOR_ORGANIZATION_ID or org_id != ONEC_CONNECTOR_ORGANIZATION_ID:
        return
    # Serialize outbox sequence allocation until COMMIT; a later committed event
    # cannot hide an earlier uncommitted sequence from the polling cursor.
    db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended('onec-outbox:' || CAST(:org AS text),0))"), {'org': org_id})
    db.execute(text("""INSERT INTO dorm_booking.onec_system_events
        (organization_id,event_id,payload) VALUES (:org,:event,CAST(:payload AS jsonb))
        ON CONFLICT (event_id) DO NOTHING"""),
        {'org': org_id, 'event': event['event_id'],
         'payload': json.dumps(event, ensure_ascii=False, default=str)})


def _schedule_onec_system_event(background_tasks: BackgroundTasks, event: dict):
    if ONEC_EVENT_RECEIVER_URL and ONEC_EVENT_RECEIVER_TOKEN:
        background_tasks.add_task(_deliver_onec_system_event, event)


@app.get('/api/admin/inventory/form-options')
def inventory_form_options(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    return {
        'buildings': rows(db, "SELECT id,name FROM dorm_booking.buildings WHERE organization_id=:o ORDER BY id", o=oid),
        'categories': rows(db, """SELECT c.id,c.name FROM dorm_booking.comfort_categories c
            JOIN dorm_booking.organizations o ON o.id=c.organization_id
            WHERE c.organization_id=:o AND c.is_active AND o.status='ACTIVE'
              AND o.platform_blocked_at IS NULL ORDER BY c.name""", o=oid),
    }


def admin_group_arrival_condition(period_alias, booking_alias):
    # Confirmed is a reservation until actual arrival is recorded.
    return (f"AND {booking_alias}.actual_check_in_at IS NOT NULL "
            f"AND {period_alias}.check_in_date<={BED_OCCUPANCY_TODAY_SQL} THEN 1")


def admin_occupancy_sql(sql, period_alias='bp', booking_alias='bk'):
    old = (f"WHEN {period_alias}.period_type='BOOKING' AND {booking_alias}.status='CONFIRMED'\n"
           f"            AND {period_alias}.check_in_date<={BED_OCCUPANCY_TODAY_SQL} THEN 1")
    new = (f"WHEN {period_alias}.period_type='BOOKING' AND {booking_alias}.status='CONFIRMED'\n"
           f"            {admin_group_arrival_condition(period_alias, booking_alias)}")
    return sql.replace(old,new,1)


def admin_inventory_physical_sql():
    # Both the admin inventory and the 1C connector share the same actual-arrival rule.
    return (admin_occupancy_sql(INVENTORY_PHYSICAL_SQL)
        .replace('), period_state AS (', '), '+ADMIN_RESIDENT_GENDER_CTES+', period_state AS (', 1)
        .replace('dorm_booking.effective_bed_gender_policy(b.id)', ADMIN_EFFECTIVE_BED_GENDER_SQL, 1)
        .replace('LEFT JOIN period_state ps ON ps.bed_id=b.id',
                 'LEFT JOIN resident_gender rg ON rg.is_block=(r.block_id IS NOT NULL) AND rg.scope_id=COALESCE(r.block_id,r.id)\nLEFT JOIN period_state ps ON ps.bed_id=b.id', 1)
        .replace('WHERE b.organization_id=:o ORDER BY', 'ORDER BY', 1))


@app.get('/api/admin/inventory')
def inventory(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    # v6.8 introduced physical-to-quota-pool links. Never mask a missing migration
    # as 'no linked beds': that could incorrectly expose reserved inventory.
    if not scalar(db, "SELECT to_regclass('dorm_booking.quota_pool_beds') IS NOT NULL"):
        fail('Отсутствует таблица dorm_booking.quota_pool_beds. Выполните '
             'backend/migrations/2026_11_12_v6_8_quota_physical_beds.sql '
             'в используемой PostgreSQL базе и перезапустите приложение.', 503)
    if not scalar(db, """SELECT EXISTS(SELECT 1 FROM information_schema.columns
          WHERE table_schema='dorm_booking' AND table_name='beds' AND column_name='tariff_id')"""):
        fail('Выполните миграцию v6.12 для сохранения базовых тарифов у койко-мест',503)
    if not scalar(db, """SELECT EXISTS(SELECT 1 FROM information_schema.columns
          WHERE table_schema='dorm_booking' AND table_name='tariffs' AND column_name='tariff_number')"""):
        fail('Не выполнена миграция v6.21: отсутствует номер тарифа внутри организации.',503)
    physical=rows(db, admin_inventory_physical_sql(), o=oid)
    # One catalog of eligible options for each bed, not N per-bed tariff selections.
    options=rows(db,"""SELECT t.id,t.tariff_number,t.building_id,t.comfort_category_id,t.room_capacity,
           t.amount,t.billing_unit,t.occupant_category,t.citizenship_category,t.season_id
        FROM dorm_booking.tariffs t WHERE t.organization_id=:o AND t.status='ACTIVE'
        ORDER BY t.building_id,t.comfort_category_id,t.room_capacity,t.amount DESC,t.id""",o=oid)
    quotas=rows(db,"""SELECT p.*,bu.name AS building_name,c.name AS category_name,
       COALESCE((SELECT jsonb_agg(jsonb_build_object('id',lt.id,'tariff_number',lt.tariff_number,
           'amount',lt.amount,'billing_unit',lt.billing_unit,'occupant_category',lt.occupant_category,
           'citizenship_category',lt.citizenship_category,'season_id',lt.season_id,
           'status',lt.status) ORDER BY lt.tariff_number)
           FROM dorm_booking.quota_pool_tariff_links link
           JOIN dorm_booking.tariffs lt ON lt.id=link.tariff_id WHERE link.pool_id=p.id),
          '[]'::jsonb) AS tariff_links,
       (SELECT count(*) FROM dorm_booking.quota_slots s WHERE s.pool_id=p.id)::INTEGER AS slots,
       (SELECT count(*) FROM dorm_booking.quota_pool_beds pb WHERE pb.pool_id=p.id)::INTEGER AS linked_beds,
       (SELECT count(*) FROM dorm_booking.quota_slots s JOIN dorm_booking.quota_slot_periods sp ON sp.slot_id=s.id
          WHERE s.pool_id=p.id AND sp.status='ACTIVE' AND sp.check_in_date<=(now() AT TIME ZONE 'Europe/Moscow')::date AND sp.check_out_date>(now() AT TIME ZONE 'Europe/Moscow')::date)::INTEGER AS occupied,
       (SELECT count(*) FROM dorm_booking.quota_slots s
          JOIN dorm_booking.quota_slot_periods sp ON sp.slot_id=s.id
          JOIN dorm_booking.bookings bk ON bk.quota_slot_period_id=sp.id
          WHERE s.pool_id=p.id AND s.status='ACTIVE' AND sp.status='ACTIVE'
            AND sp.check_out_date>(now() AT TIME ZONE 'Europe/Moscow')::date
            AND bk.status IN ('PENDING_ADMIN','CONFIRMED'))::INTEGER AS booked,
       (SELECT count(*) FROM dorm_booking.quota_slots s WHERE s.pool_id=p.id AND s.status='ACTIVE'
          AND (EXISTS (SELECT 1 FROM dorm_booking.quota_slot_periods sp
            JOIN dorm_booking.bookings bk ON bk.quota_slot_period_id=sp.id WHERE sp.slot_id=s.id AND sp.status='ACTIVE'
              AND sp.check_out_date>(now() AT TIME ZONE 'Europe/Moscow')::date
              AND bk.status IN ('PENDING_ADMIN','CONFIRMED'))
           OR EXISTS (SELECT 1 FROM dorm_booking.gpb_active_quota_holds h WHERE h.slot_id=s.id
              AND h.check_out>(now() AT TIME ZONE 'Europe/Moscow')::date)))::INTEGER AS booked_slots,
       (SELECT count(DISTINCT h.slot_id) FROM dorm_booking.gpb_active_quota_holds h
          WHERE h.pool_id=p.id AND h.check_out>(now() AT TIME ZONE 'Europe/Moscow')::date)::INTEGER AS checkout_reserved_slots
       FROM dorm_booking.quota_pools p JOIN dorm_booking.buildings bu ON bu.id=p.building_id
       JOIN dorm_booking.comfort_categories c ON c.id=p.comfort_category_id
       WHERE p.organization_id=:o AND p.deleted_at IS NULL ORDER BY p.id DESC""",o=oid)
    readiness_results=rows(db, """SELECT
        EXISTS(SELECT 1 FROM dorm_booking.booking_rules br WHERE br.organization_id=:o) AS has_booking_rules,
        EXISTS(SELECT 1 FROM dorm_booking.booking_fee_policies fp WHERE fp.organization_id=:o) AS has_booking_fee_policy
        """,o=oid)
    readiness=readiness_results[0] if readiness_results else {'has_booking_rules':False,'has_booking_fee_policy':False}
    return {'beds':physical,'quotas':quotas,'tariff_options':options,'catalog_readiness':readiness}


def collapse_admin_bookings(records):
    """One display row per application; retain the physical records for actions."""
    grouped={}
    for booking in records:
        key=('bundle',booking['bundle_id']) if booking.get('bundle_id') else ('single',booking['id'])
        grouped.setdefault(key,[]).append(booking)
    result=[]
    for (kind,_),members in grouped.items():
        if kind=='single':
            result.append(members[0]); continue
        members=sorted(members,key=lambda b:b['id'])
        # The initiating bed is submitted first; its number is shared with students.
        initiator_login=(members[0].get('bundle_initiator_login') or '').lower()
        first=next((b for b in members if initiator_login and (b.get('person_login') or '').lower()==initiator_login),members[0])
        active=[b for b in members if b['status'] in ('PENDING_ADMIN','CONFIRMED')]
        status=next((x for x in ('PENDING_ADMIN','CONFIRMED','CANCELLED_BY_ADMIN','CANCELLED','NO_SHOW','COMPLETED')
                     if any(b['status']==x for b in members)),first['status'])
        if not active and first.get('bundle_kind')=='HOSTEL_MULTI' and any(b['status']=='NO_SHOW' for b in members):
            status='NO_SHOW'
        cancelled=next((b for b in members if b['status']=='CANCELLED_BY_ADMIN'),None)
        result.append({**first,'status':status,
            'booking_amount':sum((b.get('booking_amount') or 0) for b in members),
            'check_out':max((b['check_out'] for b in members if b.get('check_out')),default=None),
            'cancel_reason':cancelled.get('cancel_reason') if cancelled else first.get('cancel_reason'),
            'bundle_members':members,
            'booking_offset_amount':(sum(b['booking_offset_amount'] for b in members if b.get('booking_offset_amount') is not None) if any(b.get('booking_offset_amount') is not None for b in members) else None),
            'bundle_can_cancel':bool(active) and first.get('bundle_status') in ('WAITING','PENDING_ADMIN','CONFIRMED')})
    return result


@app.get('/api/admin/bookings')
def admin_bookings(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    records=rows(db,BOOKINGS_QUERY+' WHERE bk.management_organization_id=:oid ORDER BY bk.created_at DESC,bk.id DESC',oid=oid)
    groups=collapse_admin_bookings(records)
    payments=rows(db,"""SELECT booking_id,bundle_id,state,amount_minor
        FROM dorm_booking.gpb_payment_orders WHERE (booking_id=ANY(CAST(:ids AS bigint[])) OR bundle_id=ANY(CAST(:groups AS bigint[])))""",
        ids=[b['id'] for b in groups if not b.get('bundle_id')],groups=[b['bundle_id'] for b in groups if b.get('bundle_id')]) if groups else []
    lookup={(('bundle',p['bundle_id']) if p['bundle_id'] else ('single',p['booking_id'])):p for p in payments}
    for b in groups:
        pay=lookup.get(('bundle',b['bundle_id']) if b.get('bundle_id') else ('single',b['id']))
        active=b.get('bundle_can_cancel',False) if b.get('bundle_id') else b['status'] in ('PENDING_ADMIN','CONFIRMED')
        members=b.get('bundle_members') or [b]
        unused=not any(m.get('actual_check_in_at') or m['status']=='COMPLETED' for m in members)
        b['admin_can_cancel']=bool(active and unused)
        if pay:
            b['payment_status']=pay['state'];b['payment_amount']=pay['amount_minor']/100
            b['admin_refund_required']=pay['state'] in ('HELD','CAPTURE_PENDING','CAPTURED')
            # Full group refund cannot include already consumed accommodation.
            b['admin_can_cancel']=bool(unused and (active or (not b.get('bundle_id') and b['status']=='NO_SHOW'))
                and (not b.get('bundle_id') or all(m['status']!='NO_SHOW' for m in members))
                and pay['state'] in ('HELD','CAPTURE_PENDING','CAPTURED'))
    return groups


class PublishRequest(BaseModel):
    bed_ids: list[int]
    action: str = 'PUBLISH'


def building_location_errors(building):
    errors = []
    if not str(building.get('address') or '').strip():
        errors.append('Укажите адрес здания')
    if not str(building.get('district') or '').strip():
        errors.append('Укажите район здания')
    if building.get('latitude') is None:
        errors.append('Укажите широту здания')
    if building.get('longitude') is None:
        errors.append('Укажите долготу здания')
    return errors


def bed_publication_errors(db, org, ids):
    """Collect every missing prerequisite before changing any selected bed."""
    checks = rows(db, """SELECT b.id,b.status,r.status AS room_status,
        r.comfort_category_id,cc.is_active AS category_active,
        f.status AS floor_status,bl.status AS block_status,bu.status AS building_status,
        bu.address,bu.district,bu.latitude,bu.longitude,
        (o.status='ACTIVE' AND o.platform_blocked_at IS NULL) AS organization_active,
        EXISTS(SELECT 1 FROM dorm_booking.booking_fee_policies fp WHERE fp.organization_id=b.organization_id) AS fee_policy,
        EXISTS(SELECT 1 FROM dorm_booking.booking_rules br WHERE br.organization_id=b.organization_id) AS booking_rules,
        EXISTS(SELECT 1 FROM dorm_booking.bed_tariff_links l JOIN dorm_booking.tariffs t
          ON t.id=l.tariff_id AND t.organization_id=l.organization_id
          WHERE l.bed_id=b.id AND l.organization_id=b.organization_id AND t.status='ACTIVE'
          AND t.building_id=r.building_id AND t.comfort_category_id=r.comfort_category_id AND t.room_capacity=r.capacity) AS active_tariff,
        dorm_booking.effective_bed_gender_policy(b.id) AS effective_gender_policy,
        EXISTS(SELECT 1 FROM dorm_booking.bed_periods bp JOIN dorm_booking.bookings bk ON bk.bed_period_id=bp.id
          WHERE bp.bed_id=b.id AND bp.status='ACTIVE' AND bp.check_out_date>CURRENT_DATE
          AND bk.booking_mode='QUOTA' AND bk.status IN ('PENDING_ADMIN','CONFIRMED')) AS quota_booking,
        EXISTS(SELECT 1 FROM dorm_booking.quota_pool_beds pb WHERE pb.bed_id=b.id AND pb.organization_id=b.organization_id) AS in_pool
        FROM dorm_booking.beds b JOIN dorm_booking.rooms r ON r.id=b.room_id AND r.organization_id=b.organization_id
        JOIN dorm_booking.floors f ON f.id=r.floor_id AND f.organization_id=b.organization_id
        JOIN dorm_booking.buildings bu ON bu.id=r.building_id AND bu.organization_id=b.organization_id
        JOIN dorm_booking.organizations o ON o.id=b.organization_id
        LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id AND bl.organization_id=b.organization_id
        LEFT JOIN dorm_booking.comfort_categories cc ON cc.id=r.comfort_category_id AND cc.organization_id=b.organization_id
        WHERE b.organization_id=:org AND b.id=ANY(:ids) ORDER BY b.id""", org=org, ids=ids)
    grouped = {}
    for item in checks:
        reasons = building_location_errors(item)
        conditions = [
            (item['status'] not in ('DRAFT','INACTIVE'), 'Недопустимый статус места для публикации'),
            (item['room_status'] not in ('ACTIVE','INACTIVE'), 'Активируйте комнату'),
            (not item['comfort_category_id'], 'Назначьте комнате категорию комфортности'),
            (bool(item['comfort_category_id']) and not item['category_active'], 'Активируйте категорию комфортности'),
            (item['floor_status']!='ACTIVE', 'Активируйте этаж'),
            (item['block_status'] not in (None,'ACTIVE'), 'Активируйте блок'),
            (item['building_status']!='ACTIVE', 'Активируйте здание'),
            (not item['organization_active'], 'Активируйте организацию'),
            (not item['fee_policy'], 'Настройте политику сбора за бронирование'),
            (not item['booking_rules'], 'Настройте правила бронирования'),
            (not item['active_tariff'], 'Назначьте активный совместимый тариф'),
            (item['effective_gender_policy']=='CONFLICT', 'Устраните конфликт ограничений по полу'),
            (item['quota_booking'], 'Место назначено действующей брони количественного пула'),
            (item['in_pool'], 'Место закреплено за количественным пулом'),
        ]
        reasons.extend(message for failed,message in conditions if failed)
        for message in reasons:
            grouped.setdefault(message, []).append(item['id'])
    return [f"{message} (мест: {len(beds)}; ID: {', '.join(str(i) for i in beds[:8])}{' и др.' if len(beds)>8 else ''})"
            for message,beds in grouped.items()]


@app.post('/api/admin/publish')
def direct_bed_publication(
    body: PublishRequest,
    db: Session = Depends(db_session),
    u: dict = Depends(current_user),
):
    """Publish selected beds and activate their rooms in the same transaction.

    Room status changes are committed only after all the selected beds pass the
    existing PostgreSQL checks (tariffs, building, category, fees, etc.).
    """
    oid = org_admin(u)
    if body.action not in ('PUBLISH', 'WITHDRAW', 'ARCHIVE', 'RESTORE') or not body.bed_ids or len(body.bed_ids) > 5000:
        fail('Выберите места (не более 5000) и действие')

    ids = sorted(set(body.bed_ids))
    try:
        # Lock exactly the organization's requested beds, in a stable order.
        beds_to_update = rows(db, """
            SELECT id, room_id, status
            FROM dorm_booking.beds
            WHERE organization_id = :org AND id = ANY(:ids)
            ORDER BY id
            FOR UPDATE
        """, org=oid, ids=ids)
        if len(beds_to_update) != len(ids):
            fail('Некоторые места не принадлежат вашей организации', 403)

        if body.action in ('ARCHIVE', 'RESTORE'):
            target_status = 'ARCHIVED' if body.action == 'ARCHIVE' else 'INACTIVE'
            pending = [bed for bed in beds_to_update if bed['status'] != target_status]
            if body.action == 'RESTORE' and any(bed['status'] != 'ARCHIVED' for bed in pending):
                fail('Ввести в эксплуатацию можно только выведенные из эксплуатации места', 409)
            if body.action == 'ARCHIVE' and pending:
                pending_ids = [bed['id'] for bed in pending]
                blocked = rows(db, """SELECT b.id FROM dorm_booking.beds b
                    WHERE b.organization_id=:org AND b.id=ANY(:ids) AND (
                      EXISTS (SELECT 1 FROM dorm_booking.quota_pool_beds pb WHERE pb.bed_id=b.id)
                      OR EXISTS (SELECT 1 FROM dorm_booking.university_bed_transfers tr WHERE tr.bed_id=b.id)
                      OR EXISTS (SELECT 1 FROM dorm_booking.bed_periods bp WHERE bp.bed_id=b.id
                        AND bp.status='ACTIVE' AND bp.check_out_date>(now() AT TIME ZONE 'Europe/Moscow')::date))""",
                    org=oid, ids=pending_ids)
                if blocked:
                    fail('Нельзя вывести из эксплуатации места с действующим или будущим периодом, привязкой к пулу или передачей другому вузу. ID: ' + ', '.join(str(b['id']) for b in blocked), 409)
            if pending:
                db.execute(text('UPDATE dorm_booking.beds SET status=:status WHERE organization_id=:org AND id=ANY(:ids)'),
                    {'status':target_status,'org':oid,'ids':[bed['id'] for bed in pending]})
            log(db,u,'BEDS_ARCHIVED' if body.action=='ARCHIVE' else 'BEDS_RESTORED','beds',None,
                details={'ids':ids,'changed':len(pending),'action':body.action})
            db.commit()
            return {'ok':True,'count':len(pending),'unchanged':len(ids)-len(pending),'status':'APPLIED'}
        if any(bed['status']=='ARCHIVED' for bed in beds_to_update):
            fail('Сначала введите места в эксплуатацию',409)
        target_status = 'ACTIVE' if body.action == 'PUBLISH' else 'INACTIVE'
        pending_beds = [bed for bed in beds_to_update if bed['status'] != target_status]
        activated_room_ids = []

        if body.action == 'PUBLISH' and pending_beds:
            errors = bed_publication_errors(db, oid, [bed['id'] for bed in pending_beds])
            if errors:
                fail('Не выполнены условия публикации:\n'+'\n'.join(errors),409)
            room_ids = sorted({bed['room_id'] for bed in pending_beds})
            inactive_rooms = rows(db, """
                SELECT r.id, r.comfort_category_id, cc.is_active AS category_active
                FROM dorm_booking.rooms r
                LEFT JOIN dorm_booking.comfort_categories cc
                    ON cc.id = r.comfort_category_id
                    AND cc.organization_id = r.organization_id
                WHERE r.organization_id = :org
                  AND r.id = ANY(CAST(:room_ids AS bigint[]))
                  AND r.status = 'INACTIVE'
                ORDER BY r.id
                FOR UPDATE OF r
            """, org=oid, room_ids=room_ids)

            for room in inactive_rooms:
                if room['comfort_category_id'] is None:
                    fail('Для публикации сначала назначьте комнате категорию комфортности', 409)
                if not room['category_active']:
                    fail('Категория комфортности комнаты неактивна', 409)

                db.execute(text("""
                    UPDATE dorm_booking.rooms
                    SET status = 'ACTIVE'
                    WHERE id = :room_id AND organization_id = :org
                """), {'room_id': room['id'], 'org': oid})
                activated_room_ids.append(room['id'])
                log(db, u, 'ROOM_ACTIVATED', 'rooms', room['id'],
                    'Комната автоматически активирована при публикации места')

        for bed in pending_beds:
            # Original stored procedure retains all the validation and audit rules.
            scalar(db, 'SELECT dorm_booking.set_bed_publication(:bid,:actor,:publish)',
                   bid=bed['id'], actor=u['id'], publish=body.action == 'PUBLISH')

        log(db, u, 'BEDS_PUBLISHED' if body.action == 'PUBLISH' else 'BEDS_WITHDRAWN',
            'beds', None, details={
                'ids': ids,
                'changed': len(pending_beds),
                'unchanged': len(ids) - len(pending_beds),
                'auto_activated_room_ids': activated_room_ids,
                'action': body.action,
            })
        db.commit()
        return {
            'ok': True,
            'count': len(pending_beds),
            'unchanged': len(ids) - len(pending_beds),
            'activated_rooms': len(activated_room_ids),
            'status': 'APPLIED',
        }
    except HTTPException:
        db.rollback()
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


class QuotaIn(BaseModel):
    building_id:int
    category_id:int
    room_capacity:int=Field(ge=1,le=20)
    gender_policy:str='ANY'
    quantity:int=Field(ge=1,le=5000)
    name:str=Field(min_length=2,max_length=255)
    inventory_mode:str='VIRTUAL'
    tariff_ids: list[int] = Field(min_length=1, max_length=100)


@app.post('/api/admin/quotas')
def quota_create(body:QuotaIn,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    if body.gender_policy not in ('MALE','FEMALE','ANY'):
        fail('Некорректное правило пола')
    if body.inventory_mode not in ('VIRTUAL','PHYSICAL'):
        fail('Некорректный тип пула',422)
    tariff_ids = validate_assigned_tariffs(db, oid, body.building_id,
                                          body.category_id, body.room_capacity, body.tariff_ids)
    try:
        qid=scalar(db,"""INSERT INTO dorm_booking.quota_pools
          (organization_id,building_id,comfort_category_id,room_capacity,gender_policy,quantity,name,created_by,inventory_mode)
          VALUES (:org,:b,:c,:cap,:g,:n,:name,:actor,:mode) RETURNING id""",
          org=oid,b=body.building_id,c=body.category_id,cap=body.room_capacity,
          g=body.gender_policy,n=body.quantity,name=body.name,actor=u['id'],mode=body.inventory_mode)
        replace_inventory_tariffs(db,'pool',qid,oid,tariff_ids)
        log(db,u,'QUOTA_DRAFT','quota_pools',qid,'Создан количественный пул')
        db.commit()
        return {'id':qid,'status':'DRAFT'}
    except SQLAlchemyError as e:
        db.rollback()
        raise wrap_db_error(e)


def validate_assigned_tariffs(db: Session, org_id: int, building_id: int,
                              comfort_id: int, capacity: int, tariff_ids: list[int]) -> list[int]:
    """Validate explicit tariff IDs, with an actionable cause for each mismatch.

    `tariff_number` is an organization-local display number. The API sends the
    global tariff id to the link table; no comma-delimited legacy values.
    """
    try:
        ids = [int(value) for value in tariff_ids]
    except (ValueError, TypeError):
        fail('Переданы некорректные идентификаторы тарифов', 422)
    if not ids or len(ids) != len(set(ids)) or len(ids) > 100 or any(i <= 0 for i in ids):
        fail('Выберите от 1 до 100 различных тарифов без повторов', 422)

    selected = rows(db, """SELECT id,tariff_number,organization_id,building_id,
                  comfort_category_id,room_capacity,status
               FROM dorm_booking.tariffs
               WHERE id=ANY(CAST(:ids AS bigint[])) AND organization_id=:org""",
               ids=ids, org=org_id)
    found = {int(t['id']): t for t in selected}
    problems = []
    for tariff_id in ids:
        tariff = found.get(tariff_id)
        if not tariff:
            problems.append(f'ID {tariff_id}: тариф не найден в вашей организации')
            continue
        label = f"№{tariff['tariff_number'] or tariff_id} (ID {tariff_id})"
        if tariff['status'] != 'ACTIVE':
            problems.append(f'{label}: тариф неактивен')
        if int(tariff['building_id']) != int(building_id):
            problems.append(f"{label}: тариф для общежития ID {tariff['building_id']}, "
                            f'а комната находится в общежитии ID {building_id}')
        if tariff['comfort_category_id'] is None or comfort_id is None or \
           int(tariff['comfort_category_id']) != int(comfort_id):
            problems.append(f"{label}: категория комфортности тарифа "
                            f"ID {tariff['comfort_category_id']} не совпадает с категорией комнаты ID {comfort_id}")
        if int(tariff['room_capacity']) != int(capacity):
            problems.append(f"{label}: тариф рассчитан на {tariff['room_capacity']}-местную "
                            f'комнату, фактическая вместимость - {capacity}')
    if problems:
        fail('Нельзя назначить выбранные тарифы: ' + '; '.join(problems[:5]) +
             (f'; и ещё {len(problems)-5} несоответствий' if len(problems)>5 else '') +
             '. Измените набор тарифов или характеристики комнаты.', 409)
    return ids


def replace_inventory_tariffs(db: Session, target: str, item_id: int,
                              org_id: int, tariff_ids: list[int]) -> None:
    if target not in ('bed', 'pool'):
        raise ValueError('Unsupported inventory kind')
    table = 'bed_tariff_links' if target == 'bed' else 'quota_pool_tariff_links'
    key = 'bed_id' if target == 'bed' else 'pool_id'
    db.execute(text(f'DELETE FROM dorm_booking.{table} WHERE {key}=:id AND organization_id=:org'),
               {'id':item_id, 'org':org_id})
    for tariff_id in tariff_ids:
        db.execute(text(f"""INSERT INTO dorm_booking.{table}
            (organization_id,{key},tariff_id) VALUES (:org,:id,:tariff)"""),
            {'org':org_id,'id':item_id,'tariff':tariff_id})


class QuotaBedSelection(BaseModel):
    bed_ids: list[int] = Field(min_length=1, max_length=5000)


@app.put('/api/admin/quotas/{quota_id}/beds')
def quota_attach_existing_beds(
    quota_id: int,
    body: QuotaBedSelection,
    db: Session = Depends(db_session),
    u: dict = Depends(current_user),
):
    """Reserve existing physical beds for a DRAFT pool, without deleting physical inventory."""
    org_id = org_admin(u)
    ids = list(dict.fromkeys(body.bed_ids))
    if len(ids) != len(body.bed_ids):
        fail('В списке повторяются койко-места', 422)
    try:
        pool = row(db, """SELECT id,status,building_id,comfort_category_id,room_capacity,gender_policy
            FROM dorm_booking.quota_pools
            WHERE id=:id AND organization_id=:org FOR UPDATE""", id=quota_id, org=org_id)
        if not pool:
            fail('Пул не найден', 404)
        if pool['status'] != 'DRAFT':
            fail('Состав физических мест изменяется только в черновике пула', 409)
        chosen = rows(db, """SELECT b.id,b.status,r.building_id,r.comfort_category_id,r.capacity,
                   dorm_booking.effective_bed_gender_policy(b.id) AS effective_gender
                   FROM dorm_booking.beds b JOIN dorm_booking.rooms r ON r.id=b.room_id
                   WHERE b.id=ANY(:ids) AND b.organization_id=:org FOR UPDATE OF b""",
                   ids=ids, org=org_id)
        if len(chosen) != len(ids):
            fail('Одно или несколько мест не найдены в организации', 422)
        existing = rows(db, """SELECT bed_id,pool_id FROM dorm_booking.quota_pool_beds
                   WHERE bed_id=ANY(:ids) AND pool_id<>:pool""", ids=ids, pool=quota_id)
        if existing:
            fail('Одно из мест уже связано с другим количественным пулом', 409)
        for bed in chosen:
            if bed['status'] == 'ARCHIVED' or bed['effective_gender'] == 'CONFLICT':
                fail(f"Место {bed['id']} архивировано или имеет конфликт ограничений по полу", 409)
            if (bed['building_id'] != pool['building_id'] or
                bed['comfort_category_id'] != pool['comfort_category_id'] or
                bed['capacity'] != pool['room_capacity']):
                fail(f"Место {bed['id']} не соответствует зданию, категории или вместимости пула", 422)
            if pool['gender_policy'] in ('MALE', 'FEMALE') and bed['effective_gender'] not in ('ANY', pool['gender_policy']):
                fail(f"Место {bed['id']} не подходит по ограничению пола", 422)
        overlapping = scalar(db, """SELECT count(*) FROM dorm_booking.bed_periods
            WHERE bed_id=ANY(:ids) AND status='ACTIVE' AND check_out_date > (now() AT TIME ZONE 'Europe/Moscow')::date""", ids=ids)
        if overlapping:
            fail('Нельзя переносить места с действующим или будущим проживанием/бронированием', 409)
        # Existing DRAFT pools from older versions may still say VIRTUAL.
        # Attaching a physical set explicitly switches them to PHYSICAL.
        db.execute(text("UPDATE dorm_booking.quota_pools SET inventory_mode='PHYSICAL' WHERE id=:id"), {'id':quota_id})
        # A previous assignment to the same DRAFT pool can be replaced atomically.
        db.execute(text('DELETE FROM dorm_booking.quota_pool_beds WHERE pool_id=:pool'), {'pool': quota_id})
        db.execute(text("UPDATE dorm_booking.beds SET status='INACTIVE' WHERE id=ANY(:ids) AND status='ACTIVE'"), {'ids': ids})
        db.execute(text("""INSERT INTO dorm_booking.quota_pool_beds(organization_id,pool_id,bed_id)
            SELECT :org,:pool,unnest(CAST(:ids AS bigint[]))"""), {'org': org_id, 'pool': quota_id, 'ids': ids})
        db.execute(text('UPDATE dorm_booking.quota_pools SET quantity=:count WHERE id=:id'), {'count': len(ids), 'id': quota_id})
        log(db,u,'QUOTA_BEDS_ATTACHED','quota_pools',quota_id,details={'bed_ids':ids})
        db.commit()
        return {'ok': True, 'pool_id': quota_id, 'linked_beds': len(ids), 'quantity': len(ids)}
    except HTTPException:
        db.rollback()
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


class InventoryTariffsIn(BaseModel):
    tariff_ids: list[int] = Field(min_length=1, max_length=100)


@app.put('/api/admin/quotas/{quota_id}/tariffs')
def admin_update_quota_tariffs(quota_id: int, body: InventoryTariffsIn,
                               db: Session = Depends(db_session), u: dict = Depends(current_user)):
    oid=org_admin(u)
    pool=row(db, """SELECT id,organization_id,building_id,comfort_category_id,
        room_capacity,status FROM dorm_booking.quota_pools
        WHERE id=:id AND organization_id=:org FOR UPDATE""", id=quota_id,org=oid)
    if not pool:
        fail('Количественный пул не найден',404)
    if pool['status']=='ACTIVE':
        fail('Перед изменением тарифов отключите пул; действующие бронирования должны завершиться.',409)
    ids=validate_assigned_tariffs(db,oid,pool['building_id'],
                                  pool['comfort_category_id'],pool['room_capacity'],body.tariff_ids)
    try:
        replace_inventory_tariffs(db,'pool',quota_id,oid,ids)
        log(db,u,'QUOTA_TARIFFS_UPDATED','quota_pools',quota_id,details={'tariff_ids':ids})
        db.commit()
        return {'ok':True,'tariff_ids':ids}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


@app.post('/api/admin/quotas/{quota_id}/{step}')
def quota_step(quota_id:int,step:str,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    if step!='activate':
        fail('Подтверждение не требуется; используйте activate')
    if not row(db,'SELECT id FROM dorm_booking.quota_pools WHERE id=:id AND organization_id=:org',id=quota_id,org=oid):
        fail('Пул не найден',404)
    if not scalar(db, "SELECT EXISTS (SELECT 1 FROM dorm_booking.quota_pool_tariff_links l JOIN dorm_booking.tariffs t ON t.id=l.tariff_id AND t.organization_id=l.organization_id WHERE l.pool_id=:pool AND t.status='ACTIVE')",pool=quota_id):
        fail('Перед публикацией пула назначьте хотя бы один тариф',409)
    linked = scalar(db, 'SELECT count(*) FROM dorm_booking.quota_pool_beds WHERE pool_id=:id', id=quota_id)
    pool = row(db, 'SELECT quantity,inventory_mode FROM dorm_booking.quota_pools WHERE id=:id', id=quota_id)
    if pool['inventory_mode']=='PHYSICAL' and (not linked or linked!=pool['quantity']):
        fail(f'Для физического пула требуется {pool["quantity"]} привязанных коек. Сейчас {linked}.',409)
    func='activate_quota_pool'
    try:
        count=scalar(db,f'SELECT dorm_booking.{func}(:id,:actor)',id=quota_id,actor=u['id'])
        log(db,u,'QUOTA_'+step.upper(),'quota_pools',quota_id,'Подтверждён количественный пул',{'count':count})
        db.commit()
        return {'ok':True,'count':count}
    except SQLAlchemyError as e:
        db.rollback()
        raise wrap_db_error(e)


class QuotaBedsAdd(BaseModel):
    bed_ids: list[int] = Field(min_length=1, max_length=5000)


@app.post('/api/admin/quotas/{quota_id}/beds/add')
def quota_add_beds(quota_id: int, body: QuotaBedsAdd,
                   db: Session = Depends(db_session), u: dict = Depends(current_user)):
    """Expand a PHYSICAL pool without replacing its existing memberships/reservations.

    The v6.41 stored function locks and validates all beds, then adjusts
    the physical set and virtual slot capacity in the same transaction.
    """
    org_id = org_admin(u)
    ids = body.bed_ids
    if len(ids) != len(set(ids)):
        fail('В списке повторяются койко-места', 422)
    pool = row(db, """SELECT id,inventory_mode,status,deleted_at
        FROM dorm_booking.quota_pools WHERE id=:pool AND organization_id=:org""",
        pool=quota_id,org=org_id)
    if not pool or pool.get('deleted_at'):
        fail('Физический пул не найден',404)
    if pool['inventory_mode'] != 'PHYSICAL' or pool['status'] not in ('DRAFT','ACTIVE','INACTIVE'):
        fail('Добавление мест допускается только для физического пула',409)
    try:
        result = row(db, "SELECT * FROM dorm_booking.add_quota_pool_beds(:pool,:actor,CAST(:ids AS bigint[]))",
                     pool=quota_id,actor=u['id'],ids=ids)
        log(db,u,'QUOTA_BEDS_ADDED','quota_pools',quota_id,
            'Койко-места добавлены в физический пул',{'bed_ids':ids})
        db.commit()
        return {'ok':True,**(result or {})}
    except HTTPException:
        db.rollback(); raise
    except SQLAlchemyError as exc:
        db.rollback(); raise wrap_db_error(exc)


class QuotaQuantityIn(BaseModel):
    quantity: int = Field(ge=1, le=50000)


@app.put('/api/admin/quotas/{quota_id}/quantity')
def change_quota_quantity(quota_id:int,body:QuotaQuantityIn,
                          db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    q=row(db,'SELECT id,status FROM dorm_booking.quota_pools WHERE id=:id AND organization_id=:o',id=quota_id,o=oid)
    if not q:
        fail('Количественный пул не найден',404)
    linked = scalar(db, 'SELECT count(*) FROM dorm_booking.quota_pool_beds WHERE pool_id=:id', id=quota_id)
    if linked and body.quantity != linked:
        fail(f'Пул связан с {linked} физическими местами. Для изменения количества сначала измените состав в черновике.',409)
    try:
        if q['status']=='DRAFT':
            db.execute(text('UPDATE dorm_booking.quota_pools SET quantity=:n WHERE id=:id'),
                       {'n':body.quantity,'id':quota_id})
        elif q['status']=='ACTIVE':
            scalar(db,'SELECT dorm_booking.resize_quota_pool(:id,:actor,:n)',
                   id=quota_id,actor=u['id'],n=body.quantity)
        else:
            fail('Изменить количество можно только в черновике или активном пуле',409)
        log(db,u,'QUOTA_RESIZED','quota_pools',quota_id,details={'quantity':body.quantity})
        db.commit()
        return {'ok':True,'quantity':body.quantity}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


class QuotaBedsRelease(BaseModel):
    bed_ids: list[int] = Field(min_length=1,max_length=5000)


@app.put('/api/admin/quotas/{quota_id}/release-beds')
def quota_release_beds(quota_id:int,body:QuotaBedsRelease,
                       db:Session=Depends(db_session),u:dict=Depends(current_user)):
    """Unlink selected beds from PHYSICAL pools; no automatic publication.

    SQL function performs the tenant/auth, period, quota-slot and capacity checks
    under row locks. Requires v6.11 migration.
    """
    oid=org_admin(u)
    if not row(db,'SELECT id FROM dorm_booking.quota_pools WHERE id=:id AND organization_id=:org',
               id=quota_id,org=oid):
        fail('Количественный пул не найден',404)
    if len(body.bed_ids)!=len(set(body.bed_ids)):
        fail('Список содержит повторяющиеся места',422)
    try:
        result=row(db,"SELECT * FROM dorm_booking.release_quota_pool_beds(:pool,:actor,CAST(:ids AS bigint[]))",pool=quota_id,actor=u['id'],ids=body.bed_ids)
        log(db,u,'QUOTA_BEDS_RELEASED','quota_pools',quota_id,
            'Физические койки исключены из количественного пула',
            {'bed_ids':body.bed_ids,'linked_beds':result['linked_beds'],
             'new_status':result['new_status']})
        db.commit()
        return {'ok':True,**result}
    except HTTPException:
        db.rollback()
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


@app.put('/api/admin/quotas/{quota_id}/disable')
def disable_quota(quota_id:int,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    q=row(db,'SELECT id,status FROM dorm_booking.quota_pools WHERE id=:id AND organization_id=:o',id=quota_id,o=oid)
    if not q:
        fail('Количественный пул не найден',404)
    if q['status']!='ACTIVE':
        fail('Отключать можно только активный пул',409)
    try:
        db.execute(text("UPDATE dorm_booking.quota_pools SET status='INACTIVE' WHERE id=:id"),{'id':quota_id})
        log(db,u,'QUOTA_DISABLED','quota_pools',quota_id)
        db.commit()
        return {'ok':True}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


@app.delete('/api/admin/quotas/{quota_id}')
def archive_quota(quota_id:int,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    """Soft delete. Keep slots and reservations for financial/audit history."""
    oid=org_admin(u)
    try:
        pool=row(db,'''SELECT id,name,status,inventory_mode,deleted_at
            FROM dorm_booking.quota_pools WHERE id=:id AND organization_id=:org
            FOR UPDATE''',id=quota_id,org=oid)
        if not pool or pool['deleted_at']:
            fail('Количественный пул не найден или уже удалён',404)
        linked=scalar(db,'SELECT count(*) FROM dorm_booking.quota_pool_beds WHERE pool_id=:id',id=quota_id)
        if linked:
            fail(f'Нельзя удалить пул «{pool["name"]}»: за ним закреплено {linked} физических коек. '
                 'Сначала исключите их из пула через «Состав коек» или «Освободить все койки».',409)
        pending=scalar(db,'''SELECT count(*) FROM dorm_booking.quota_slots qs
            JOIN dorm_booking.quota_slot_periods qp ON qp.slot_id=qs.id
            JOIN dorm_booking.bookings bk ON bk.quota_slot_period_id=qp.id
            WHERE qs.pool_id=:id AND qp.status='ACTIVE' AND qp.check_out_date>(now() AT TIME ZONE 'Europe/Moscow')::date
              AND bk.status IN ('PENDING_ADMIN','CONFIRMED')''',id=quota_id)
        if pending:
            fail(f'Нельзя удалить пул «{pool["name"]}»: есть {pending} текущих или будущих бронирований. '
                 'Историю бронирований необходимо сохранить; сначала урегулируйте заявки.',409)
        db.execute(text('''UPDATE dorm_booking.quota_pools
            SET status='INACTIVE',deleted_at=now(),deleted_by=:actor
            WHERE id=:id AND organization_id=:org'''),
            {'actor':u['id'],'id':quota_id,'org':oid})
        log(db,u,'QUOTA_ARCHIVED','quota_pools',quota_id,
            f'Пул «{pool["name"]}» удалён из рабочего списка с сохранением истории')
        db.commit()
        return {'ok':True,'message':'Пул удалён из рабочего списка, история сохранена'}
    except HTTPException:
        db.rollback(); raise
    except SQLAlchemyError as e:
        db.rollback(); raise wrap_db_error(e)


class NewBuilding(BaseModel):
    name:str
    address:str=''
    district:str=''
    latitude:Optional[float]=None
    longitude:Optional[float]=None
    building_layout:str='CORRIDOR'
    building_type:str='DORMITORY'
    total_floors:Optional[int]=Field(default=None,ge=1)
    description:Optional[str]=None
    gender_policy:str='ANY'
    allow_guests: bool=False
    settlement_category: Optional[str] = None


def resolve_building_settlement_category(value: Optional[str], required: bool,
                                         existing: Optional[str] = None) -> Optional[str]:
    # A hidden/empty frontend field is not an invalid category. Retain an
    # earlier assignment while the organization has disabled the restriction.
    category = value.strip() if value is not None else None
    category = category or None
    if category not in (None, 'VO', 'DORM_6', 'PETERHOF', 'DORM_11'):
        fail('Выберите категорию заселения: ВО, Общ. №6, Петергоф или Общ. №11.', 422)
    if required and category is None:
        fail('При включённом ограничении поселения обязательно укажите категорию общежития.', 422)
    return existing if category is None and not required else category


def six_decimal_coordinate(value: Optional[float], limit: int):
    if value is None:
        return None
    if not -limit <= value <= limit:
        fail('Координата вне допустимого диапазона', 422)
    return float(Decimal(str(value)).quantize(Decimal('0.000001'), rounding=ROUND_HALF_UP))



# v7.9: tenant-scoped faculty directory. Academic buildings are not dormitories.
class FacultyIn(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    district: str = Field(min_length=1, max_length=255)


class FacultyBuildingIn(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    address: str = Field(min_length=1, max_length=500)
    latitude: float = Field(ge=-90, le=90, allow_inf_nan=False)
    longitude: float = Field(ge=-180, le=180, allow_inf_nan=False)


def university_admin(db, u):
    oid = org_admin(u)
    if (u.get('organization_type') or scalar(db, "SELECT organization_type FROM dorm_booking.organizations WHERE id=:id", id=oid)) != 'UNIVERSITY':
        fail('Раздел доступен только университетам', 403)
    return oid


def faculty_text(value: str, label: str) -> str:
    value = value.strip()
    if not value:
        fail(f'Заполните поле «{label}»', 422)
    return value


def faculty_directory(db: Session, oid: int):
    faculties = rows(db, '''SELECT id,name,district FROM dorm_booking.faculties
        WHERE organization_id=:org ORDER BY lower(name),id''', org=oid)
    buildings = rows(db, '''SELECT fb.id,fb.faculty_id,fb.name,fb.address,fb.latitude,fb.longitude,
        o.brand_primary_color AS organization_primary_color
        FROM dorm_booking.faculty_buildings fb JOIN dorm_booking.organizations o ON o.id=fb.organization_id
        WHERE fb.organization_id=:org ORDER BY lower(fb.name),fb.id''', org=oid)
    grouped = {f['id']: [] for f in faculties}
    for b in buildings:
        if b['faculty_id'] in grouped:
            grouped[b['faculty_id']].append(b)
    return [{**f, 'buildings': grouped[f['id']]} for f in faculties]


@app.get('/api/admin/faculties')
def admin_faculties(db: Session=Depends(db_session), u: dict=Depends(current_user)):
    return faculty_directory(db, university_admin(db,u))


@app.get('/api/catalog/faculties')
def catalog_faculties(db: Session=Depends(db_session), u: dict=Depends(current_user)):
    if not u.get('organization_id') or u.get('platform_support_mode'):
        return []
    return faculty_directory(db, u['organization_id'])


def faculty_write(db, u, query, params, event, entity, name):
    try:
        result = scalar(db, query, **params)
        if result is None:
            fail('Объект не найден в вашей организации', 404)
        log(db, u, event, entity, result, name)
        db.commit()
        return {'id': result}
    except IntegrityError:
        db.rollback()
        fail('Такой объект уже существует или связанный факультет недоступен', 409)
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


@app.post('/api/admin/faculties')
def faculty_create(body: FacultyIn, db: Session=Depends(db_session), u: dict=Depends(current_user)):
    oid = university_admin(db,u)
    name = faculty_text(body.name, 'Название факультета')
    district = faculty_text(body.district, 'Район')
    return faculty_write(db,u,'''INSERT INTO dorm_booking.faculties(organization_id,name,district)
        VALUES (:org,:name,:district) RETURNING id''',dict(org=oid,name=name,district=district),'FACULTY_CREATED','faculties',name)


@app.put('/api/admin/faculties/{faculty_id}')
def faculty_update(faculty_id: int, body: FacultyIn, db: Session=Depends(db_session), u: dict=Depends(current_user)):
    oid = university_admin(db,u)
    name = faculty_text(body.name, 'Название факультета')
    district = faculty_text(body.district, 'Район')
    return faculty_write(db,u,'''UPDATE dorm_booking.faculties SET name=:name,district=:district
        WHERE id=:id AND organization_id=:org RETURNING id''',dict(org=oid,id=faculty_id,name=name,district=district),'FACULTY_UPDATED','faculties',name)


@app.delete('/api/admin/faculties/{faculty_id}')
def faculty_delete(faculty_id: int, db: Session=Depends(db_session), u: dict=Depends(current_user)):
    oid = university_admin(db,u)
    return faculty_write(db,u,'''DELETE FROM dorm_booking.faculties WHERE id=:id AND organization_id=:org
        RETURNING id''',dict(org=oid,id=faculty_id),'FACULTY_DELETED','faculties','Удаление факультета и учебных корпусов')


def faculty_building_values(body):
    return dict(name=faculty_text(body.name, 'Название корпуса'), address=faculty_text(body.address, 'Адрес'),
        lat=six_decimal_coordinate(body.latitude,90), lon=six_decimal_coordinate(body.longitude,180))


@app.post('/api/admin/faculties/{faculty_id}/buildings')
def faculty_building_create(faculty_id: int, body: FacultyBuildingIn, db: Session=Depends(db_session), u: dict=Depends(current_user)):
    oid = university_admin(db,u)
    values = faculty_building_values(body)
    return faculty_write(db,u,'''INSERT INTO dorm_booking.faculty_buildings(organization_id,faculty_id,name,address,latitude,longitude)
        SELECT organization_id,id,:name,:address,:lat,:lon FROM dorm_booking.faculties WHERE id=:faculty AND organization_id=:org
        RETURNING id''',dict(org=oid,faculty=faculty_id,**values),'FACULTY_BUILDING_CREATED','faculty_buildings',values['name'])


@app.put('/api/admin/faculties/{faculty_id}/buildings/{building_id}')
def faculty_building_update(faculty_id: int, building_id: int, body: FacultyBuildingIn, db: Session=Depends(db_session), u: dict=Depends(current_user)):
    oid = university_admin(db,u)
    values = faculty_building_values(body)
    return faculty_write(db,u,'''UPDATE dorm_booking.faculty_buildings SET name=:name,address=:address,latitude=:lat,longitude=:lon
        WHERE id=:id AND faculty_id=:faculty AND organization_id=:org RETURNING id''',
        dict(org=oid,faculty=faculty_id,id=building_id,**values),'FACULTY_BUILDING_UPDATED','faculty_buildings',values['name'])


@app.delete('/api/admin/faculties/{faculty_id}/buildings/{building_id}')
def faculty_building_delete(faculty_id: int, building_id: int, db: Session=Depends(db_session), u: dict=Depends(current_user)):
    oid = university_admin(db,u)
    return faculty_write(db,u,'''DELETE FROM dorm_booking.faculty_buildings WHERE id=:id AND faculty_id=:faculty AND organization_id=:org
        RETURNING id''',dict(org=oid,faculty=faculty_id,id=building_id),'FACULTY_BUILDING_DELETED','faculty_buildings','Удаление учебного корпуса')

@app.post('/api/admin/buildings')
def add_building(body:NewBuilding,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    return _add_building(body,db,u)


def _add_building(body:NewBuilding,db:Session,u:dict,*,commit=True):
    oid=org_admin(u)
    try:
        if body.building_layout not in ('CORRIDOR','BLOCK','APARTMENT','MIXED'):
            fail('Недопустимая планировка общежития',422)
        if body.gender_policy not in ('ANY','MALE','FEMALE'):
            fail('Недопустимое правило размещения по полу',422)
        if body.building_type not in ('DORMITORY','APARTMENT'):
            fail('Недопустимый тип здания',422)
        settlement_category = resolve_building_settlement_category(
            body.settlement_category, student_dormitory_assignment_required(db, oid))
        # Temporary collision-proof code during INSERT; after IDENTITY allocation the final code
        # is derived from the real ID. Legacy user codes remain unchanged.
        temporary_code = 'SYS_NEW_' + secrets.token_hex(12).upper()
        bid=scalar(db,"""INSERT INTO dorm_booking.buildings(organization_id,code,name,address,district,
            latitude,longitude,building_layout,building_type,total_floors,description,gender_policy,allow_guests,settlement_category,status)
          VALUES (:org,:code,:name,:addr,:district,:lat,:lon,:layout,:type,:floors,:desc,:g,:guests,:settlement_category,'DRAFT') RETURNING id""",
          org=oid,code=temporary_code,name=body.name.strip(),addr=body.address,district=body.district,
          lat=six_decimal_coordinate(body.latitude,90),lon=six_decimal_coordinate(body.longitude,180),
          layout=body.building_layout,type=body.building_type,floors=body.total_floors,
          desc=body.description,g=body.gender_policy,guests=body.allow_guests,settlement_category=settlement_category)
        generated_code = f'SYS_BUILDING_{bid}'
        if scalar(db, 'SELECT 1 FROM dorm_booking.buildings WHERE organization_id=:org AND code=:code',
                  org=oid, code=generated_code):
            generated_code = 'SYS_BUILDING_' + secrets.token_hex(10).upper()
        db.execute(text('UPDATE dorm_booking.buildings SET code=:code WHERE id=:id AND organization_id=:org'),
                   {'code':generated_code,'id':bid,'org':oid})
        log(db,u,'BUILDING_CREATED','buildings',bid,body.name)
        if commit: db.commit()
        return {'id':bid}
    except SQLAlchemyError as e:
        db.rollback()
        raise wrap_db_error(e)


class NewFloor(BaseModel):
    building_id:int
    floor_number:int
    gender_policy:str='ANY'


@app.post('/api/admin/floors')
def add_floor(body:NewFloor,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    return _add_floor(body,db,u)


def _add_floor(body:NewFloor,db:Session,u:dict,*,commit=True):
    oid=org_admin(u)
    bid=row(db,'SELECT id FROM dorm_booking.buildings WHERE id=:id AND organization_id=:o',id=body.building_id,o=oid)
    if not bid:
        fail('Здание не найдено',404)
    try:
        fid=scalar(db,"""INSERT INTO dorm_booking.floors(organization_id,building_id,floor_number,gender_policy)
            VALUES(:o,:b,:n,:g) RETURNING id""",o=oid,b=body.building_id,n=body.floor_number,g=body.gender_policy)
        log(db,u,'FLOOR_CREATED','floors',fid)
        if commit: db.commit()
        return {'id':fid}
    except SQLAlchemyError as e:
        db.rollback()
        raise wrap_db_error(e)


class NewRoom(BaseModel):
    building_id:int
    floor_id:int
    block_id:Optional[int]=None
    category_id:int
    room_number:str
    capacity:int=Field(ge=1,le=50)
    gender_policy:str='ANY'


@app.post('/api/admin/rooms')
def add_room(body:NewRoom,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    return _add_room(body,db,u)


def _add_room(body:NewRoom,db:Session,u:dict,*,commit=True):
    oid=org_admin(u)
    if not row(db,"""SELECT f.id FROM dorm_booking.floors f
          WHERE f.id=:f AND f.building_id=:b AND f.organization_id=:org""",
          f=body.floor_id,b=body.building_id,org=oid):
        fail('Этаж не принадлежит выбранному общежитию',404)
    if not row(db,"""SELECT id FROM dorm_booking.comfort_categories
        WHERE id=:c AND organization_id=:org""",c=body.category_id,org=oid):
        fail('Категория комфортности не найдена',404)
    # Explain inherited gender policy BEFORE PostgreSQL constraints fire.
    inherited = row(db, '''SELECT bu.gender_policy AS building_gender,
        f.gender_policy AS floor_gender, bu.name AS building_name,
        f.floor_number FROM dorm_booking.floors f
        JOIN dorm_booking.buildings bu ON bu.id=f.building_id
        WHERE f.id=:floor AND bu.id=:building AND bu.organization_id=:org''',
        floor=body.floor_id, building=body.building_id, org=oid)
    inherited=inherited or {}
    building_gender=inherited.get('building_gender')
    floor_gender=inherited.get('floor_gender')
    names={'FEMALE':'только женщины','MALE':'только мужчины'}
    gender=body.gender_policy
    if gender not in ('ANY','MALE','FEMALE'):
        fail('Укажите пол комнаты: мужчины, женщины или без отдельного ограничения.', 422)
    for source, parent_gender in [('общежития', building_gender),
                                  ('этажа', floor_gender)]:
        if parent_gender in names and gender in names and parent_gender != gender:
            fail(f'Нельзя создать комнату «{body.room_number}»: правило {source} - «{names[parent_gender]}», '
                 f'а для комнаты выбрано «{names[gender]}». Выберите совместимое ограничение.', 409)
    if building_gender in names and floor_gender in names and building_gender != floor_gender:
        fail('Этаж имеет ограничение по полу, противоречащее правилу общежития. Исправьте параметры этажа.', 409)
    if body.block_id is not None:
        block_gender = row(db, 'SELECT gender_policy FROM dorm_booking.blocks WHERE id=:id AND floor_id=:floor AND organization_id=:org',
                           id=body.block_id, floor=body.floor_id, org=oid)
        if block_gender and block_gender.get('gender_policy') in names:
            rule=block_gender['gender_policy']
            if gender in names and gender != rule:
                fail(f'Нельзя создать комнату «{body.room_number}»: блок предназначен для '
                     f'«{names[rule]}», а комната - для «{names[gender]}».',409)
            if any(g in names and g != rule for g in (building_gender, floor_gender)):
                fail('Ограничение блока противоречит ограничению этажа или здания. Исправьте настройки блока.', 409)
        building=row(db,'SELECT building_layout FROM dorm_booking.buildings WHERE id=:id AND organization_id=:org',id=body.building_id,org=oid)
        if building and building.get('building_layout')=='CORRIDOR':
            fail('Коридорное общежитие не поддерживает блоки',409)
        block=row(db,"""SELECT bl.id,(SELECT count(*) FROM dorm_booking.rooms r
             WHERE r.block_id=bl.id)::INTEGER AS room_count
             FROM dorm_booking.blocks bl WHERE bl.id=:bl AND bl.organization_id=:org
             AND bl.building_id=:b AND bl.floor_id=:f""",
             bl=body.block_id,org=oid,b=body.building_id,f=body.floor_id)
        if not block:
            fail('Блок не относится к выбранному этажу',404)
        if block['room_count']>=4:
            fail('В блоке не может быть более четырёх комнат',409)
    try:
        rid=scalar(db,"""INSERT INTO dorm_booking.rooms(organization_id,building_id,floor_id,block_id,
           comfort_category_id,room_number,capacity,gender_policy)
           VALUES (:o,:b,:f,:bl,:c,:num,:cap,:g) RETURNING id""",
           o=oid,b=body.building_id,f=body.floor_id,bl=body.block_id,c=body.category_id,
           num=body.room_number,cap=body.capacity,g=body.gender_policy)
        log(db,u,'ROOM_CREATED','rooms',rid)
        if commit: db.commit()
        return {'id':rid}
    except SQLAlchemyError as e:
        db.rollback()
        raise wrap_db_error(e)


@app.put('/api/admin/rooms/{room_id}/activate')
def admin_room_activate(
    room_id: int,
    db: Session = Depends(db_session),
    u: dict = Depends(current_user),
):
    """Activate an organization-owned room without publishing its beds."""
    oid = org_admin(u)

    try:
        room = row(db, """
            SELECT
                r.id,
                r.room_number,
                r.status,
                r.comfort_category_id,
                cc.is_active AS category_active
            FROM dorm_booking.rooms r
            LEFT JOIN dorm_booking.comfort_categories cc
              ON cc.id = r.comfort_category_id
             AND cc.organization_id = r.organization_id
            WHERE r.id = :room_id
              AND r.organization_id = :org_id
            FOR UPDATE OF r
        """, room_id=room_id, org_id=oid)

        if room is None:
            fail('Комната не найдена', 404)

        if room['status'] == 'ACTIVE':
            return {
                'ok': True,
                'room_id': room_id,
                'status': 'ACTIVE',
            }

        if room['comfort_category_id'] is None:
            fail('Перед активацией назначьте комнате категорию комфортности', 409)

        if not room['category_active']:
            fail('Категория комфортности комнаты неактивна', 409)

        db.execute(text("""
            UPDATE dorm_booking.rooms
            SET status = 'ACTIVE'
            WHERE id = :room_id
              AND organization_id = :org_id
        """), {'room_id': room_id, 'org_id': oid})

        log(
            db,
            u,
            'ROOM_ACTIVATED',
            'rooms',
            room_id,
            f"Активирована комната {room['room_number']}",
        )
        db.commit()
        return {
            'ok': True,
            'room_id': room_id,
            'status': 'ACTIVE',
        }
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


class BlockStatusIn(BaseModel):
    status: str


@app.put('/api/admin/blocks/{block_id}/status')
def update_block_status(block_id:int,body:BlockStatusIn,
                        db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    if body.status not in ('ACTIVE','INACTIVE'):
        fail('Недопустимый статус блока')
    block=row(db,"""SELECT bl.id,bl.status,
          (SELECT count(*) FROM dorm_booking.rooms r WHERE r.block_id=bl.id)::INTEGER AS rooms_count
          FROM dorm_booking.blocks bl WHERE bl.id=:id AND bl.organization_id=:o""",
          id=block_id,o=oid)
    if not block:
        fail('Блок не найден',404)
    if body.status=='ACTIVE' and not (2<=block['rooms_count']<=4):
        fail('Для активации блок должен включать 2–3 комнаты',409)
    try:
        db.execute(text('UPDATE dorm_booking.blocks SET status=:status WHERE id=:id'),
            {'status':body.status,'id':block_id})
        log(db,u,'BLOCK_STATUS_CHANGED','blocks',block_id,body.status)
        db.commit()
        return {'ok':True}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


class FloorUpdate(BaseModel):
    name: Optional[str] = Field(default=None, max_length=100)
    gender_policy: Optional[str] = None
    status: str = 'ACTIVE'


@app.put('/api/admin/floors/{floor_id}')
def admin_update_floor(floor_id:int,body:FloorUpdate,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    if body.gender_policy not in (None,'ANY','MALE','FEMALE') or body.status not in ('ACTIVE','INACTIVE'):
        fail('Недопустимый пол или статус этажа',422)
    if not row(db,'SELECT id FROM dorm_booking.floors WHERE id=:id AND organization_id=:org',id=floor_id,org=oid):
        fail('Этаж не найден',404)
    try:
        db.execute(text('''UPDATE dorm_booking.floors SET name=:name,gender_policy=COALESCE(:gender,gender_policy_declared),status=:status
                   WHERE id=:id AND organization_id=:org'''),{'name':body.name,'gender':body.gender_policy,
                   'status':body.status,'id':floor_id,'org':oid})
        log(db,u,'FLOOR_UPDATED','floors',floor_id)
        db.commit()
        return {'ok':True}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


class BlockUpdate(BaseModel):
    name: str = Field(min_length=1, max_length=150)
    gender_policy: Optional[str] = None


@app.put('/api/admin/blocks/{block_id}')
def admin_update_block(block_id:int,body:BlockUpdate,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    if body.gender_policy not in (None,'ANY','MALE','FEMALE'):
        fail('Недопустимый пол блока',422)
    if not row(db,'SELECT id FROM dorm_booking.blocks WHERE id=:id AND organization_id=:org',id=block_id,org=oid):
        fail('Блок не найден',404)
    try:
        db.execute(text('UPDATE dorm_booking.blocks SET name=:name,gender_policy=COALESCE(:gender,gender_policy_declared) WHERE id=:id'),
                   {'name':body.name.strip(),'gender':body.gender_policy,'id':block_id})
        log(db,u,'BLOCK_UPDATED','blocks',block_id)
        db.commit()
        return {'ok':True}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


class RoomUpdate(BaseModel):
    room_number: str = Field(min_length=1, max_length=64)
    capacity: int = Field(ge=1, le=50)
    comfort_category_id: int
    gender_policy: Optional[str] = None
    block_id: Optional[int] = None


@app.put('/api/admin/rooms/{room_id}')
def admin_update_room(room_id:int,body:RoomUpdate,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    existing=row(db,'SELECT id,building_id,floor_id,block_id FROM dorm_booking.rooms WHERE id=:id AND organization_id=:org',id=room_id,org=oid)
    if not existing:
        fail('Комната не найдена',404)
    if body.gender_policy not in (None,'ANY','MALE','FEMALE'):
        fail('Недопустимое правило размещения',422)
    if not row(db,'SELECT id FROM dorm_booking.comfort_categories WHERE id=:id AND organization_id=:org AND is_active',id=body.comfort_category_id,org=oid):
        fail('Выберите действующую категорию комфортности',422)
    if body.block_id is not None:
        block=row(db,"""SELECT bl.id,(SELECT count(*) FROM dorm_booking.rooms r WHERE r.block_id=bl.id AND r.id<>:room) AS rooms_count
          FROM dorm_booking.blocks bl WHERE bl.id=:id AND bl.building_id=:b AND bl.floor_id=:f AND bl.organization_id=:org""",
          id=body.block_id,b=existing['building_id'],f=existing['floor_id'],org=oid,room=room_id)
        if not block or block['rooms_count']>=4:
            fail('Неверный блок или в нём уже четыре комнаты',409)
    try:
        db.execute(text('''UPDATE dorm_booking.rooms SET room_number=:number,capacity=:cap,
          comfort_category_id=:category,gender_policy=COALESCE(:gender,gender_policy_declared),block_id=:block
          WHERE id=:id AND organization_id=:org'''),
          {'number':body.room_number.strip(),'cap':body.capacity,'category':body.comfort_category_id,
           'gender':body.gender_policy,'block':body.block_id,'id':room_id,'org':oid})
        log(db,u,'ROOM_UPDATED','rooms',room_id)
        db.commit()
        return {'ok':True}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


class NewBed(BaseModel):
    room_id:int
    bed_number:Optional[str]=None
    gender_policy: str = "ANY"


@app.post('/api/admin/beds')
def add_bed(body:NewBed,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    return _add_bed(body,db,u)


def _add_bed(body:NewBed,db:Session,u:dict,*,commit=True):
    oid=org_admin(u)
    if not row(db,'SELECT 1 FROM dorm_booking.rooms WHERE id=:id AND organization_id=:o',id=body.room_id,o=oid):
        fail('Комната не найдена',404)
    if body.gender_policy not in ('ANY','MALE','FEMALE'):
        fail('Недопустимое ограничение по полу', 422)
    number=(body.bed_number or '').strip()
    if len(number)>64:
        fail('Номер койко-места не может быть длиннее 64 символов',422)
    try:
        bid=scalar(db,"""INSERT INTO dorm_booking.beds(organization_id,room_id,bed_number,gender_policy)
           VALUES(:o,:r,:number,:gender) RETURNING id""",o=oid,r=body.room_id,number=number or None,gender=body.gender_policy)
        log(db,u,'BED_CREATED','beds',bid)
        if commit: db.commit()
        return {'id':bid}
    except SQLAlchemyError as e:
        db.rollback()
        raise wrap_db_error(e)


class BedEdit(BaseModel):
    bed_number: str = Field(min_length=1, max_length=64)
    gender_policy: Optional[str] = None
    tariff_id: Optional[int] = Field(default=None, gt=0)
    tariff_ids: Optional[list[int]] = Field(default=None, max_length=100)


@app.put('/api/admin/beds/{bed_id}')
def admin_edit_bed(bed_id: int, body: BedEdit,
                   db: Session = Depends(db_session),
                   u: dict = Depends(current_user)):
    org_id = org_admin(u)
    if body.gender_policy not in (None,'ANY','MALE','FEMALE'):
        fail('Недопустимое ограничение по полу', 422)
    bed = row(db, '''SELECT id,room_id,bed_number,status,tariff_id FROM dorm_booking.beds
        WHERE id=:id AND organization_id=:org''', id=bed_id, org=org_id)
    if not bed:
        fail('Место не найдено', 404)
    if bed['status']=='ARCHIVED':
        fail('Сначала введите койко-место в эксплуатацию',409)
    room_data = row(db, """SELECT building_id,comfort_category_id,capacity
        FROM dorm_booking.rooms WHERE id=:id""",id=bed['room_id'])
    ids = body.tariff_ids if body.tariff_ids is not None else ([body.tariff_id] if body.tariff_id else [])
    # Allow clearing the selection to return the bed to a non-bookable state.
    if ids:
        ids=validate_assigned_tariffs(db,org_id,room_data['building_id'],
             room_data['comfort_category_id'],room_data['capacity'],ids)
    try:
        db.execute(text('''UPDATE dorm_booking.beds SET bed_number=:number,
             gender_policy=COALESCE(:gender,gender_policy_declared), tariff_id=:tariff WHERE id=:id AND organization_id=:org'''),
            {'number':body.bed_number.strip(),'gender':body.gender_policy,
             'tariff':ids[0] if ids else None,'id':bed_id,'org':org_id})
        replace_inventory_tariffs(db,'bed',bed_id,org_id,ids)
        log(db,u,'BED_UPDATED','beds',bed_id,details={'tariff_ids':ids})
        db.commit()
        return {'ok':True,'id':bed_id}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


# Column names presented to administrators; English names remain accepted for older templates.
STUDENT_IMPORT_HEADERS = {
    'Логин':'login', 'Пароль':'password', 'Фамилия':'last_name',
    'Имя':'first_name', 'Отчество':'middle_name', 'Пол':'gender',
    'Гражданство':'citizenship_category', 'Основа обучения':'education_basis',
    'Статус обучения':'study_status', 'Дата окончания обучения':'study_end_date',
    'Дата начала обучения':'study_start_date', 'Льгота':'benefit', 'Номер студенческого билета':'student_ticket_number',
    'Факультет':'faculty', 'Программа обучения':'education_program', 'Курс':'course_number',
    'Уровень образования':'education_level', 'Форма обучения':'study_form', 'Группа':'group_name',
}
STUDENT_UPDATE_IMPORT_HEADERS = {
    key: value for key, value in STUDENT_IMPORT_HEADERS.items() if key != 'Пароль'
}
SETTLEMENT_IMPORT_HEADERS = {
    'Логин': 'login', 'Номер студенческого билета': 'student_ticket_number',
    'Доступные общежития': 'allowed_dormitory_group',
    'Дата начала поселения': 'settlement_start_date',
    'Дата окончания поселения': 'settlement_end_date',
    'Нарушение №1': 'violation_1', 'Нарушение №2': 'violation_2', 'Причина': 'violation_reason',
}
BED_IMPORT_HEADERS = {
    'Общежитие':'building', 'Здание':'building', 'Апартаменты':'building', 'Этаж':'floor', 'Блок':'block',
    'Номер комнаты':'room_number', 'Комната':'room_number',
    'Вместимость':'capacity', 'Категория комфортности':'category',
    'Номер койко-места':'bed_number', 'Номер места':'bed_number',
    'Пол':'gender_policy', 'ID тарифа':'tariff_id',
    'Номера тарифов':'tariff_numbers', 'Номер тарифа':'tariff_numbers',
    'ID комнаты':'room_id', 'Статус койко-места':'bed_status',
    'Статус места':'bed_status', 'Состояние койко-места':'bed_status',
    'Статус':'bed_status', 'status':'bed_status', 'bed_status':'bed_status',
    'ID койко-места':'bed_id', 'ID места':'bed_id', 'bed_id':'bed_id',
    'Занятость':'occupancy', 'Будущие бронирования':'has_future_booking',
    'Логин':'occupancy_login',
    'Статус комнаты':'room_status', 'Статус этажа':'floor_status',
    'Статус блока':'block_status', 'Тарифы':'tariff_details',
    'ID пула':'pool_id', 'Название пула':'pool_name',
}
IMPORT_GENDER_VALUES = {
    'МУЖСКОЙ':'MALE', 'МУЖЧИНЫ':'MALE', 'М':'MALE', 'MALE':'MALE',
    'ЖЕНСКИЙ':'FEMALE', 'ЖЕНЩИНЫ':'FEMALE', 'Ж':'FEMALE', 'FEMALE':'FEMALE',
    'ЛЮБОЙ':'ANY', 'ЛЮБОЙ ПОЛ':'ANY', 'БЕЗ ОГРАНИЧЕНИЙ':'ANY', 'ANY':'ANY',
}


def _static_inventory_gender(gender, *parents):
    """Resolve Excel/manual input against permanent hierarchy only.

    SQL triggers remain authoritative on write. Occupancy-derived restrictions
    must not be copied back into the permanent fields by import or edit.
    """
    policies = {value for value in (gender, *parents) if value in ('MALE', 'FEMALE')}
    if len(policies) > 1:
        raise ValueError('Пол койко-места противоречит ограничению здания/этажа/блока/комнаты')
    return next(iter(policies), 'ANY')


def _room_parent_genders(room):
    return tuple(room.get(key) for key in ('building_gender_policy', 'floor_gender_policy',
                                           'block_gender_policy', 'room_gender_policy'))


def _excel_choice(value, mapping):
    if value is None or str(value).strip() == '':
        return ''
    return mapping.get(str(value).strip().upper(), str(value).strip().upper())


def _excel_int(value, title, required=False):
    if value is None or str(value).strip() == '':
        if required:
            raise ValueError(f'{title}: заполните обязательное поле')
        return None
    try:
        number = int(value)
        if number < 1 or isinstance(value, bool) or str(value).strip() not in {str(number), f'{number}.0'}:
            raise ValueError()
        return number
    except (ValueError, TypeError):
        raise ValueError(f'{title}: «{value}» - требуется положительное целое число') from None


def _excel_tariff_numbers(value):
    """Organization-local tariff numbers, optionally separated by commas."""
    if value is None or str(value).strip() == '':
        return []
    raw = str(value).strip()
    parts = [part.strip() for part in raw.split(',')]
    if not 1 <= len(parts) <= 100 or any(not re.fullmatch(r'[1-9]\d*(?:\.0)?', part) for part in parts):
        raise ValueError('Номера тарифов: введите положительные номера через запятую, например «1, 2, 4»')
    numbers = [int(part.split('.')[0]) for part in parts]
    if any(number > 2147483647 for number in numbers) or len(set(numbers)) != len(numbers):
        raise ValueError('Номера тарифов: номера должны быть уникальными положительными целыми числами')
    return numbers


def _excel_bed_number(value):
    result = str(value or '').strip()
    if result.endswith('.0') and result[:-2].isdigit():
        result = result[:-2]
    if not result or len(result) > 64:
        raise ValueError('Номер койко-места: заполните номер длиной не более 64 символов')
    return result


BED_IMPORT_STATUS_VALUES = {
    'DRAFT': 'DRAFT', 'ЧЕРНОВИК': 'DRAFT', 'НЕ ОПУБЛИКОВАНО': 'DRAFT',
    'ACTIVE': 'ACTIVE', 'АКТИВНО': 'ACTIVE', 'АКТИВЕН': 'ACTIVE',
    'АКТИВНА': 'ACTIVE', 'АКТИВНЫЙ': 'ACTIVE', 'ОПУБЛИКОВАНО': 'ACTIVE', 'ОПУБЛИКОВАН': 'ACTIVE',
    'INACTIVE': 'INACTIVE', 'НЕАКТИВНО': 'INACTIVE', 'НЕАКТИВЕН': 'INACTIVE',
    'НЕАКТИВНА': 'INACTIVE', 'НЕАКТИВНЫЙ': 'INACTIVE', 'СНЯТО С ПУБЛИКАЦИИ': 'INACTIVE',
    'СНЯТА С ПУБЛИКАЦИИ': 'INACTIVE',
    'ARCHIVED': 'ARCHIVED', 'АРХИВ': 'ARCHIVED', 'В АРХИВЕ': 'ARCHIVED',
    'АРХИВИРОВАНО': 'ARCHIVED', 'АРХИВИРОВАН': 'ARCHIVED',
}


def _excel_bed_status(value):
    if value is None or str(value).strip() == '':
        return None
    raw = re.sub(r'\s+', ' ', str(value).strip().upper().replace('Ё', 'Е'))
    status = BED_IMPORT_STATUS_VALUES.get(raw)
    if status is None:
        raise ValueError('Статус койко-места: используйте «Черновик», «Активно» или «Неактивно»')
    return status


def _inventory_sync_status_blocker(bed, target_status, organization_active, fee_policy_exists):
    """Return a safe, user-facing reason when a proposed status transition is not supported."""
    current = bed.get('status')
    if target_status == 'ARCHIVED':
        return 'Архивирование койко-мест через Excel-сверку не выполняется.'
    if current == 'ARCHIVED':
        return 'Место уже находится в архиве; восстановление через Excel-сверку не выполняется.'
    if target_status == 'DRAFT' and current == 'ACTIVE':
        return 'Опубликованное место нельзя вернуть в черновик через Excel-сверку. Сначала снимите его с публикации.'
    if target_status != 'ACTIVE':
        return None
    if current not in ('DRAFT', 'INACTIVE'):
        return 'Публиковать можно только черновик или снятое с публикации место.'
    if bed.get('room_status') != 'ACTIVE':
        return 'Комната неактивна.'
    if bed.get('floor_status') != 'ACTIVE':
        return 'Этаж неактивен.'
    if bed.get('block_status') not in (None, 'ACTIVE'):
        return 'Блок неактивен.'
    if bed.get('building_status') != 'ACTIVE':
        return 'Общежитие неактивно.'
    if not bed.get('category_active'):
        return 'Категория комфортности комнаты отсутствует или неактивна.'
    if not organization_active:
        return 'Организация неактивна или заблокирована платформой.'
    if not fee_policy_exists:
        return 'Для организации не настроена политика сбора за бронирование.'
    if not bed.get('has_active_tariff_link'):
        return 'Для места не назначен активный тариф.'
    if bed.get('effective_gender_policy') == 'CONFLICT':
        return 'У места конфликт ограничений по полу.'
    if bed.get('has_active_quota_booking'):
        return 'Место уже назначено действующей или будущей брони количественного пула.'
    return None


def _inventory_sync_live_bed(db: Session, org_id: int, bed_id: int):
    """Fetch and lock the current bed hierarchy and publication prerequisites."""
    return row(db, """SELECT b.id,b.status,b.room_id,b.bed_number,r.room_number,
        bu.id AS building_id,f.id AS floor_id,bl.id AS block_id,r.status AS room_status,
        f.status AS floor_status,bl.status AS block_status,bu.status AS building_status,
        cc.is_active AS category_active,
        (EXISTS(SELECT 1 FROM dorm_booking.bed_tariff_links l
          JOIN dorm_booking.tariffs t ON t.id=l.tariff_id AND t.organization_id=l.organization_id
          WHERE l.bed_id=b.id AND l.organization_id=b.organization_id AND t.status='ACTIVE'
            AND t.building_id=r.building_id AND t.comfort_category_id=r.comfort_category_id
            AND t.room_capacity=r.capacity)
         OR EXISTS(SELECT 1 FROM dorm_booking.tariffs t
          WHERE t.id=b.tariff_id AND t.organization_id=b.organization_id AND t.status='ACTIVE'
            AND t.building_id=r.building_id AND t.comfort_category_id=r.comfort_category_id
            AND t.room_capacity=r.capacity)) AS has_active_tariff_link,
        dorm_booking.effective_bed_gender_policy(b.id) AS effective_gender_policy,
        EXISTS(SELECT 1 FROM dorm_booking.bed_periods bp
          JOIN dorm_booking.bookings bk ON bk.bed_period_id=bp.id AND bk.booking_mode='QUOTA'
          WHERE bp.bed_id=b.id AND bp.status='ACTIVE' AND bp.check_out_date>CURRENT_DATE
            AND bk.status IN ('PENDING_ADMIN','CONFIRMED')) AS has_active_quota_booking
        FROM dorm_booking.beds b
        JOIN dorm_booking.rooms r ON r.id=b.room_id AND r.organization_id=b.organization_id
        JOIN dorm_booking.floors f ON f.id=r.floor_id AND f.organization_id=r.organization_id
        JOIN dorm_booking.buildings bu ON bu.id=r.building_id AND bu.organization_id=r.organization_id
        LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id AND bl.organization_id=r.organization_id
        LEFT JOIN dorm_booking.comfort_categories cc
          ON cc.id=r.comfort_category_id AND cc.organization_id=r.organization_id
        WHERE b.id=:bed AND b.organization_id=:org FOR UPDATE OF b""",
        bed=bed_id, org=org_id)


def _inventory_sync_new_bed_status_blocker(room, target_status, tariff_ids,
                                           organization_active, fee_policy_exists,
                                           gender_policy):
    if target_status == 'ARCHIVED':
        return 'Новое койко-место нельзя сразу создать в архиве.'
    if target_status != 'ACTIVE':
        return None
    if room.get('room_status') != 'ACTIVE':
        return 'Комната неактивна.'
    if room.get('floor_status') != 'ACTIVE':
        return 'Этаж неактивен.'
    if room.get('block_status') not in (None, 'ACTIVE'):
        return 'Блок неактивен.'
    if room.get('building_status') != 'ACTIVE':
        return 'Общежитие неактивно.'
    if not room.get('category_active'):
        return 'Категория комфортности комнаты отсутствует или неактивна.'
    if not organization_active:
        return 'Организация неактивна или заблокирована платформой.'
    if not fee_policy_exists:
        return 'Для организации не настроена политика сбора за бронирование.'
    if not tariff_ids:
        return 'Для публикации нового места укажите минимум один активный тариф.'
    policies = {value for value in (
        room.get('building_gender_policy'), room.get('floor_gender_policy'),
        room.get('block_gender_policy'), room.get('room_gender_policy'), gender_policy
    ) if value in ('MALE', 'FEMALE')}
    if len(policies) > 1:
        return 'У места конфликт ограничений по полу.'
    return None


def _build_inventory_reconciliation_plan(db: Session, org_id: int,
                                         raw_rows: list[tuple[int, dict]],
                                         has_status_column: bool,
                                         compared_columns: Optional[set[str]] = None) -> dict:
    """Compare an Excel inventory snapshot with the organization's live registry."""
    buildings = rows(db, """SELECT id,code,name,building_layout,total_floors,status,gender_policy
        FROM dorm_booking.buildings WHERE organization_id=:org""", org=org_id)
    floors = rows(db, """SELECT id,building_id,floor_number,status,gender_policy
        FROM dorm_booking.floors WHERE organization_id=:org""", org=org_id)
    blocks = rows(db, """SELECT id,building_id,floor_id,name,code,status,gender_policy
        FROM dorm_booking.blocks WHERE organization_id=:org""", org=org_id)
    categories = rows(db, """SELECT id,name,is_active FROM dorm_booking.comfort_categories
        WHERE organization_id=:org""", org=org_id)
    rooms = rows(db, """SELECT id,building_id,floor_id,block_id,room_number,capacity,
        comfort_category_id,status,gender_policy FROM dorm_booking.rooms
        WHERE organization_id=:org""", org=org_id)
    tariffs = rows(db, """SELECT id,tariff_number,building_id,comfort_category_id,
        room_capacity,status FROM dorm_booking.tariffs WHERE organization_id=:org""", org=org_id)
    existing_beds = rows(db, """SELECT b.id,b.room_id,b.bed_number,b.status,b.gender_policy,
        r.room_number,r.capacity,r.comfort_category_id,r.status AS room_status,
        r.gender_policy AS room_gender_policy,
        f.id AS floor_id,f.floor_number,f.status AS floor_status,f.gender_policy AS floor_gender_policy,
        bl.id AS block_id,bl.name AS block_name,bl.status AS block_status,
        bl.gender_policy AS block_gender_policy,
        bu.id AS building_id,bu.name AS building_name,bu.code AS building_code,
        bu.status AS building_status,bu.gender_policy AS building_gender_policy,
        cc.name AS category_name,cc.is_active AS category_active,
        EXISTS(SELECT 1 FROM dorm_booking.bed_tariff_links l
          JOIN dorm_booking.tariffs t ON t.id=l.tariff_id AND t.organization_id=l.organization_id
          WHERE l.bed_id=b.id AND l.organization_id=b.organization_id AND t.status='ACTIVE'
            AND t.building_id=r.building_id AND t.comfort_category_id=r.comfort_category_id
            AND t.room_capacity=r.capacity)
          OR EXISTS(SELECT 1 FROM dorm_booking.tariffs t
          WHERE t.id=b.tariff_id AND t.organization_id=b.organization_id AND t.status='ACTIVE'
            AND t.building_id=r.building_id AND t.comfort_category_id=r.comfort_category_id
            AND t.room_capacity=r.capacity)
          AS has_active_tariff_link,
        dorm_booking.effective_bed_gender_policy(b.id) AS effective_gender_policy,
        EXISTS(SELECT 1 FROM dorm_booking.bed_periods bp
          JOIN dorm_booking.bookings bk ON bk.bed_period_id=bp.id AND bk.booking_mode='QUOTA'
          WHERE bp.bed_id=b.id AND bp.status='ACTIVE'
            AND bp.check_out_date>CURRENT_DATE
            AND bk.status IN ('PENDING_ADMIN','CONFIRMED')) AS has_active_quota_booking,
        EXISTS(SELECT 1 FROM dorm_booking.bed_periods bp
          WHERE bp.bed_id=b.id AND bp.status='ACTIVE'
            AND bp.check_in_date <= (now() AT TIME ZONE 'Europe/Moscow')::date
            AND bp.check_out_date > (now() AT TIME ZONE 'Europe/Moscow')::date) AS occupied_now,
        EXISTS(SELECT 1 FROM dorm_booking.bed_periods bp
          WHERE bp.bed_id=b.id AND bp.status='ACTIVE'
            AND bp.check_out_date > (now() AT TIME ZONE 'Europe/Moscow')::date) AS has_future_booking,
        COALESCE((SELECT jsonb_agg(jsonb_build_object(
            'id',t.id,'tariff_number',t.tariff_number,'amount',t.amount,
            'billing_unit',t.billing_unit,'occupant_category',t.occupant_category,
            'citizenship_category',t.citizenship_category,'status',t.status)
          ORDER BY t.tariff_number,t.id)
          FROM (
            SELECT DISTINCT t.id,t.tariff_number,t.amount,t.billing_unit,
                t.occupant_category,t.citizenship_category,t.status
            FROM (
              SELECT l.tariff_id FROM dorm_booking.bed_tariff_links l
                WHERE l.organization_id=b.organization_id AND l.bed_id=b.id
              UNION SELECT b.tariff_id WHERE b.tariff_id IS NOT NULL
            ) linked JOIN dorm_booking.tariffs t ON t.id=linked.tariff_id
              AND t.organization_id=b.organization_id AND t.status='ACTIVE'
          ) t), '[]'::jsonb) AS active_tariffs,
        (SELECT pb.pool_id FROM dorm_booking.quota_pool_beds pb
          WHERE pb.organization_id=b.organization_id AND pb.bed_id=b.id) AS pool_id,
        (SELECT qp.name FROM dorm_booking.quota_pool_beds pb
          JOIN dorm_booking.quota_pools qp ON qp.id=pb.pool_id
          WHERE pb.organization_id=b.organization_id AND pb.bed_id=b.id) AS pool_name
        FROM dorm_booking.beds b
        JOIN dorm_booking.rooms r ON r.id=b.room_id AND r.organization_id=b.organization_id
        JOIN dorm_booking.floors f ON f.id=r.floor_id AND f.organization_id=r.organization_id
        JOIN dorm_booking.buildings bu ON bu.id=r.building_id AND bu.organization_id=r.organization_id
        LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id AND bl.organization_id=r.organization_id
        LEFT JOIN dorm_booking.comfort_categories cc
          ON cc.id=r.comfort_category_id AND cc.organization_id=r.organization_id
        WHERE b.organization_id=:org""", org=org_id)
    organization = row(db, """SELECT status,platform_blocked_at FROM dorm_booking.organizations
        WHERE id=:org""", org=org_id) or {}
    organization_active = organization.get('status') == 'ACTIVE' and not organization.get('platform_blocked_at')
    fee_policy_exists = bool(scalar(db, """SELECT EXISTS(SELECT 1 FROM dorm_booking.booking_fee_policies
        WHERE organization_id=:org)""", org=org_id))

    norm = lambda value: str(value or '').strip().casefold()
    buildings_by_id = {int(item['id']): item for item in buildings}
    floors_by_id = {int(item['id']): item for item in floors}
    blocks_by_id = {int(item['id']): item for item in blocks}
    rooms_by_id = {int(item['id']): item for item in rooms}
    floor_by_key = {(int(item['building_id']), int(item['floor_number'])): item for item in floors}
    rooms_by_key = {}
    for item in rooms:
        rooms_by_key[(int(item['floor_id']), item['block_id'], norm(item['room_number']))] = item
    beds_by_key = {(int(item['room_id']), norm(item['bed_number'])): item for item in existing_beds}
    beds_by_id = {int(item['id']): item for item in existing_beds}
    tariffs_by_id = {int(item['id']): item for item in tariffs}
    tariffs_by_number = {}
    for item in tariffs:
        if item.get('tariff_number') is not None:
            tariffs_by_number.setdefault(int(item['tariff_number']), []).append(item)
    counts_by_room = {}
    for item in existing_beds:
        if item['status'] != 'ARCHIVED':
            counts_by_room[int(item['room_id'])] = counts_by_room.get(int(item['room_id']), 0) + 1

    new_floors, new_blocks, new_rooms, new_beds = {}, {}, {}, {}
    status_changes, row_errors = [], []
    occupancy_differences, other_field_differences = [], []
    seen_beds, seen_bed_ids = set(), set()
    compared_columns = set(compared_columns or ({'bed_status'} if has_status_column else set()))
    allowed_gender = {**IMPORT_GENDER_VALUES, **reference_input_values(db, 'gender_policy')}

    bed_status_labels = {'DRAFT': 'Черновик', 'ACTIVE': 'Активно',
                         'INACTIVE': 'Неактивно', 'ARCHIVED': 'В архиве'}
    structure_status_values = {
        'ACTIVE': 'ACTIVE', 'АКТИВНО': 'ACTIVE', 'АКТИВЕН': 'ACTIVE', 'АКТИВНА': 'ACTIVE',
        'INACTIVE': 'INACTIVE', 'НЕАКТИВНО': 'INACTIVE', 'НЕАКТИВЕН': 'INACTIVE', 'НЕАКТИВНА': 'INACTIVE',
    }
    structure_status_labels = {'ACTIVE': 'Активно', 'INACTIVE': 'Неактивно'}

    def display(value):
        if value is None or value == '':
            return '—'
        if isinstance(value, bool):
            return 'Да' if value else 'Нет'
        return str(value)

    def excel_boolean(value, title):
        if value is None or str(value).strip() == '':
            return None
        raw = re.sub(r'\s+', ' ', str(value).strip().upper().replace('Ё', 'Е'))
        yes = {'ДА', 'YES', 'TRUE', '1', 'ЗАНЯТО', 'ЕСТЬ'}
        no = {'НЕТ', 'NO', 'FALSE', '0', 'СВОБОДНО', 'ОТСУТСТВУЕТ'}
        if raw in yes:
            return True
        if raw in no:
            return False
        raise ValueError(f'{title}: используйте «Да» или «Нет»')

    def excel_structure_status(value, title):
        if value is None or str(value).strip() == '':
            return None
        raw = re.sub(r'\s+', ' ', str(value).strip().upper().replace('Ё', 'Е'))
        result = structure_status_values.get(raw)
        if result is None:
            raise ValueError(f'{title}: используйте «Активно» или «Неактивно»')
        return result

    def active_tariff_items(bed):
        value = bed.get('active_tariffs') or []
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except (TypeError, ValueError):
                value = []
        return value if isinstance(value, list) else []

    def tariff_details_for(bed):
        parts = []
        for tariff in active_tariff_items(bed):
            amount = tariff.get('amount')
            try:
                amount_label = f'{Decimal(str(amount)):,.2f}'.replace(',', ' ')
            except Exception:
                amount_label = str(amount or '')
            unit = 'сут.' if tariff.get('billing_unit') == 'DAY' else 'мес.'
            parts.append(f"№{tariff.get('tariff_number') or tariff.get('id')} · {amount_label} ₽ / {unit}")
        return '; '.join(parts)

    def add_difference(target, index, bed, field, excel_value, current_value, note=''):
        target.append({
            'id': f'diff:{int(bed["id"]) if bed and bed.get("id") is not None else "room"}:{index}:{len(target)}',
            'row': index, 'bed_id': int(bed['id']) if bed and bed.get('id') is not None else None,
            'label': (f'{bed.get("building_name", "")} · этаж {bed.get("floor_number", "")} · '
                      f'комната {bed.get("room_number", "")} · место {bed.get("bed_number", "")}'
                      if bed else 'Помещение из Excel'),
            'field': field, 'excel_value': display(excel_value),
            'current_value': display(current_value), 'note': note,
        })

    def one(items, title, predicate):
        found = [item for item in items if predicate(item)]
        if len(found) != 1:
            raise ValueError(f'{title}: ' + ('не найдено' if not found else 'несколько совпадений; уточните значение'))
        return found[0]

    def add_error(index, error):
        row_errors.append({'row': index, 'error': str(error)})

    for index, record in raw_rows:
        try:
            bed_number = _excel_bed_number(record.get('bed_number'))
            gender = _excel_choice(record.get('gender_policy'), allowed_gender) or 'ANY'
            if gender not in ('ANY', 'MALE', 'FEMALE'):
                raise ValueError(f'Пол: «{record.get("gender_policy")}» — мужчины, женщины или без ограничений')
            desired_status = _excel_bed_status(record.get('bed_status')) if has_status_column else None

            room_id_value = record.get('room_id')
            if room_id_value is not None and str(room_id_value).strip():
                room_id = _excel_int(room_id_value, 'ID комнаты', True)
                room = rooms_by_id.get(room_id)
                if not room:
                    raise ValueError(f'ID комнаты {room_id}: комната организации не найдена')
                room_ref = ('existing', room_id)
                room_info = {
                    'building_id': int(room['building_id']),
                    'building_name': buildings_by_id[int(room['building_id'])]['name'],
                    'building_status': buildings_by_id[int(room['building_id'])]['status'],
                    'building_gender_policy': buildings_by_id[int(room['building_id'])].get('gender_policy'),
                    'floor_id': int(room['floor_id']), 'floor_number': int(floors_by_id[int(room['floor_id'])]['floor_number']),
                    'floor_status': floors_by_id[int(room['floor_id'])]['status'],
                    'floor_gender_policy': floors_by_id[int(room['floor_id'])].get('gender_policy'),
                    'block_id': int(room['block_id']) if room.get('block_id') is not None else None,
                    'block_name': blocks_by_id[int(room['block_id'])]['name'] if room.get('block_id') is not None else '',
                    'block_status': blocks_by_id[int(room['block_id'])]['status'] if room.get('block_id') is not None else None,
                    'block_gender_policy': blocks_by_id[int(room['block_id'])].get('gender_policy') if room.get('block_id') is not None else None,
                    'room_id': room_id, 'room_number': str(room['room_number']),
                    'capacity': int(room['capacity']),
                    'comfort_category_id': int(room['comfort_category_id']) if room.get('comfort_category_id') is not None else None,
                    'category_active': next((bool(c['is_active']) for c in categories
                        if c['id'] == room.get('comfort_category_id')), False),
                    'room_status': room['status'], 'room_gender_policy': room.get('gender_policy'),
                    'floor_action_id': None, 'block_action_id': None, 'room_action_id': None,
                }
            else:
                building_name = str(record.get('building') or '').strip()
                if not building_name:
                    raise ValueError('Общежитие: укажите название, код или ID')
                building = one(buildings, 'Общежитие', lambda b: building_name.casefold() in
                    {str(b['name']).strip().casefold(), str(b['code']).strip().casefold(), str(b['id'])})
                building_id = int(building['id'])
                floor_no = _excel_int(record.get('floor'), 'Этаж', True)
                floor = floor_by_key.get((building_id, floor_no))
                floor_action_id = None
                floor_id = None
                if floor:
                    floor_id = int(floor['id'])
                    floor_status = floor['status']
                    floor_gender = floor.get('gender_policy')
                else:
                    if building.get('total_floors') is not None and floor_no > int(building['total_floors']):
                        raise ValueError(f'Этаж {floor_no}: превышает этажность общежития ({building["total_floors"]})')
                    floor_action_id = f'floor:{building_id}:{floor_no}'
                    new_floors.setdefault(floor_action_id, {
                        'id': floor_action_id, 'type': 'ADD_FLOOR', 'building_id': building_id,
                        'building_name': building['name'], 'floor_number': floor_no, 'row_numbers': []})
                    floor_status, floor_gender = 'ACTIVE', None

                block_name = str(record.get('block') or '').strip()
                block_id = None
                block_action_id = None
                block_status = None
                block_gender = None
                if block_name:
                    if len(block_name) > 150:
                        raise ValueError('Блок: название не может превышать 150 символов')
                    if building.get('building_layout') == 'CORRIDOR':
                        raise ValueError('Блок: в коридорном общежитии блоки не предусмотрены')
                    if floor_id is not None:
                        matches = [b for b in blocks if int(b['floor_id']) == floor_id and
                            block_name.casefold() in {str(b['name']).strip().casefold(),
                                str(b['code']).strip().casefold(), str(b['id'])}]
                    else:
                        matches = []
                    if len(matches) > 1:
                        raise ValueError(f'Блок «{block_name}»: несколько совпадений на этаже')
                    if matches:
                        block_id = int(matches[0]['id'])
                        block_status = matches[0]['status']
                        block_gender = matches[0].get('gender_policy')
                    else:
                        block_action_id = f'block:{building_id}:{floor_no}:{block_name.casefold()}'
                        new_blocks.setdefault(block_action_id, {
                            'id': block_action_id, 'type': 'ADD_BLOCK', 'building_id': building_id,
                            'building_name': building['name'], 'floor_number': floor_no,
                            'floor_id': floor_id, 'floor_action_id': floor_action_id,
                            'name': block_name, 'row_numbers': []})
                        block_status, block_gender = 'ACTIVE', 'ANY'

                room_number = str(record.get('room_number') or '').strip()
                if not room_number or len(room_number) > 64:
                    raise ValueError('Номер комнаты: заполните номер длиной не более 64 символов')
                block_ref_id = block_id if block_action_id is None else block_action_id
                found = None
                if floor_id is not None:
                    found = rooms_by_key.get((floor_id, block_id, room_number.casefold()))
                    same_number = [r for r in rooms if int(r['floor_id']) == floor_id and
                        norm(r['room_number']) == room_number.casefold()]
                    if block_id is None and not found and any(r['block_id'] is not None for r in same_number):
                        raise ValueError(f'Комната «{room_number}» уже есть в блоке: уточните столбец «Блок»')
                else:
                    found = None
                capacity_value = _excel_int(record.get('capacity'), 'Вместимость')
                category_raw = str(record.get('category') or '').strip()
                category = None
                if category_raw:
                    category = one(categories, 'Категория комфортности', lambda c: category_raw.casefold() in
                        {str(c['name']).strip().casefold(), str(c['id'])})
                if found:
                    room_id = int(found['id'])
                    room_ref = ('existing', room_id)
                    room_info = {
                        'building_id': building_id, 'building_name': building['name'],
                        'building_status': building['status'], 'building_gender_policy': building.get('gender_policy'),
                        'floor_id': floor_id, 'floor_number': floor_no, 'floor_status': floor_status,
                        'floor_gender_policy': floor_gender, 'block_id': block_id,
                        'block_name': block_name, 'block_status': block_status,
                        'block_gender_policy': block_gender, 'room_id': room_id,
                        'room_number': room_number, 'capacity': int(found['capacity']),
                        'comfort_category_id': int(found['comfort_category_id']) if found.get('comfort_category_id') is not None else None,
                        'category_active': next((bool(c['is_active']) for c in categories
                            if c['id'] == found.get('comfort_category_id')), False),
                        'room_status': found['status'], 'room_gender_policy': found.get('gender_policy'),
                        'floor_action_id': None, 'block_action_id': None, 'room_action_id': None,
                    }
                else:
                    if capacity_value is None or not 1 <= capacity_value <= 50:
                        raise ValueError(f'Комната «{room_number}» отсутствует: укажите вместимость 1–50')
                    if not category or not category['is_active']:
                        raise ValueError(f'Комната «{room_number}» отсутствует: укажите действующую категорию комфортности')
                    room_action_id = f'room:{building_id}:{floor_no}:{str(block_ref_id or "_").casefold()}:{room_number.casefold()}'
                    if block_ref_id is not None and room_action_id not in new_rooms:
                        if block_action_id:
                            existing_siblings = 0
                            planned_siblings = sum(1 for planned in new_rooms.values()
                                if planned.get('block_action_id') == block_action_id)
                        else:
                            existing_siblings = sum(1 for existing_room in rooms
                                if existing_room.get('block_id') == block_id)
                            planned_siblings = sum(1 for planned in new_rooms.values()
                                if planned.get('block_id') == block_id)
                        if existing_siblings + planned_siblings + 1 > 4:
                            raise ValueError(f'Блок «{block_name}»: допускается максимум 4 комнаты')
                    room_ref = ('new', room_action_id)
                    details = {
                        'id': room_action_id, 'type': 'ADD_ROOM', 'building_id': building_id,
                        'building_name': building['name'], 'floor_number': floor_no,
                        'floor_id': floor_id, 'floor_action_id': floor_action_id,
                        'block_id': block_id, 'block_action_id': block_action_id,
                        'block_name': block_name, 'room_number': room_number,
                        'capacity': capacity_value, 'comfort_category_id': int(category['id']),
                        'category_name': category['name'], 'row_numbers': [],
                    }
                    prior = new_rooms.get(room_action_id)
                    if prior and (prior['capacity'] != capacity_value or
                                  prior['comfort_category_id'] != int(category['id'])):
                        raise ValueError(f'Комната «{room_number}»: конфликт вместимости или категории в Excel')
                    new_rooms.setdefault(room_action_id, details)
                    room_info = {
                        'building_id': building_id, 'building_name': building['name'],
                        'building_status': building['status'], 'building_gender_policy': building.get('gender_policy'),
                        'floor_id': floor_id, 'floor_number': floor_no, 'floor_status': floor_status,
                        'floor_gender_policy': floor_gender, 'block_id': block_id,
                        'block_name': block_name, 'block_status': block_status,
                        'block_gender_policy': block_gender, 'room_id': None,
                        'room_number': room_number, 'capacity': capacity_value,
                        'comfort_category_id': int(category['id']), 'category_active': True,
                        'room_status': 'ACTIVE', 'room_gender_policy': 'ANY',
                        'floor_action_id': floor_action_id, 'block_action_id': block_action_id,
                        'room_action_id': room_action_id,
                    }

            excel_bed_id = None
            if 'bed_id' in compared_columns and record.get('bed_id') is not None and str(record.get('bed_id')).strip():
                excel_bed_id = _excel_int(record.get('bed_id'), 'ID койко-места', True)
                if excel_bed_id not in beds_by_id:
                    raise ValueError(f'ID койко-места {excel_bed_id}: место организации не найдено')
                if excel_bed_id in seen_bed_ids:
                    raise ValueError(f'ID койко-места {excel_bed_id}: повторяется в Excel')
                seen_bed_ids.add(excel_bed_id)

            bed_key = (room_ref, bed_number.casefold())
            if bed_key in seen_beds and excel_bed_id is None:
                raise ValueError(f'Номер койко-места «{bed_number}»: повторяется в Excel')
            seen_beds.add(bed_key)
            existing_bed = (beds_by_id.get(excel_bed_id) if excel_bed_id is not None else
                beds_by_key.get((room_info['room_id'], bed_number.casefold())) if room_info.get('room_id') else None)
            if existing_bed:
                # The exported bed ID is the stable identity. Compare every other
                # exported field against the live row, even if a value was edited.
                current_bed_label = (f'{existing_bed.get("building_name", "")} · этаж {existing_bed.get("floor_number", "")} · '
                    f'комната {existing_bed.get("room_number", "")} · место {existing_bed.get("bed_number", "")}')
                seen_beds.add((('existing', int(existing_bed['room_id'])), norm(existing_bed['bed_number'])))
                seen_bed_ids.add(int(existing_bed['id']))

                def compare_field(column, title, excel_value, current_value, target='fields', note='Это информационное расхождение; поле не изменяется через сверку.'):
                    if column not in compared_columns:
                        return
                    target_list = occupancy_differences if target == 'occupancy' else other_field_differences
                    if norm(excel_value) != norm(current_value):
                        add_difference(target_list, index, existing_bed, title, excel_value, current_value, note)
                        target_list[-1]['label'] = current_bed_label

                # Identity, location, and room characteristics.
                compare_field('bed_number', 'Номер койко-места', bed_number, existing_bed.get('bed_number'))
                compare_field('building', 'Общежитие', record.get('building'), existing_bed.get('building_name'))
                compare_field('floor', 'Этаж', record.get('floor'), existing_bed.get('floor_number'))
                compare_field('block', 'Блок', record.get('block') or '', existing_bed.get('block_name') or '')
                compare_field('room_number', 'Номер комнаты', record.get('room_number'), existing_bed.get('room_number'))
                compare_field('room_id', 'ID комнаты', record.get('room_id'), existing_bed.get('room_id'))
                if 'capacity' in compared_columns:
                    excel_capacity = _excel_int(record.get('capacity'), 'Вместимость')
                    compare_field('capacity', 'Вместимость комнаты', excel_capacity, existing_bed.get('capacity'))
                compare_field('category', 'Категория комфортности', record.get('category') or '', existing_bed.get('category_name') or '')

                # Gender, tariffs, and pool assignment.
                if 'gender_policy' in compared_columns:
                    excel_gender = _excel_choice(record.get('gender_policy'), allowed_gender) or None
                    if excel_gender and excel_gender not in ('ANY', 'MALE', 'FEMALE'):
                        raise ValueError(f'Пол: «{record.get("gender_policy")}» — мужчины, женщины или без ограничений')
                    resolved_excel_gender = _static_inventory_gender(excel_gender or 'ANY', *_room_parent_genders(existing_bed))
                    current_static_gender = _static_inventory_gender(existing_bed.get('gender_policy'), *_room_parent_genders(existing_bed))
                    compare_field('gender_policy', 'Ограничение по полу', resolved_excel_gender, current_static_gender)
                if 'tariff_numbers' in compared_columns:
                    excel_tariffs = sorted(_excel_tariff_numbers(record.get('tariff_numbers')))
                    current_tariffs = sorted(int(t['tariff_number']) for t in active_tariff_items(existing_bed)
                                             if t.get('tariff_number') is not None)
                    if excel_tariffs != current_tariffs:
                        add_difference(other_field_differences, index, existing_bed, 'Номера тарифов',
                            ', '.join(map(str, excel_tariffs)) or '—',
                            ', '.join(map(str, current_tariffs)) or '—')
                        other_field_differences[-1]['label'] = current_bed_label
                compare_field('tariff_details', 'Параметры тарифов', record.get('tariff_details') or '',
                              tariff_details_for(existing_bed))
                if 'pool_id' in compared_columns:
                    excel_pool_id = _excel_int(record.get('pool_id'), 'ID пула')
                    compare_field('pool_id', 'ID пула', excel_pool_id, existing_bed.get('pool_id'))
                compare_field('pool_name', 'Название пула', record.get('pool_name') or '', existing_bed.get('pool_name') or '')

                # Occupancy and future bookings are calculated from live periods;
                # Excel can report discrepancies but cannot change booking state.
                if 'occupancy' in compared_columns:
                    excel_occupied = excel_boolean(record.get('occupancy'), 'Занятость')
                    compare_field('occupancy', 'Занятость', excel_occupied,
                        bool(existing_bed.get('occupied_now')), target='occupancy',
                        note='Занятость определяется действующими бронированиями в системе и не меняется через Excel.')
                if 'has_future_booking' in compared_columns:
                    excel_future = excel_boolean(record.get('has_future_booking'), 'Будущие бронирования')
                    compare_field('has_future_booking', 'Будущие бронирования', excel_future,
                        bool(existing_bed.get('has_future_booking')), target='occupancy',
                        note='Будущие бронирования определяются системой и не меняются через Excel.')

                # Parent-object states are checked too, but are informational only.
                for column, title, current in (
                    ('room_status', 'Статус комнаты', existing_bed.get('room_status')),
                    ('floor_status', 'Статус этажа', existing_bed.get('floor_status')),
                    ('block_status', 'Статус блока', existing_bed.get('block_status')),
                ):
                    if column in compared_columns:
                        excel_state = excel_structure_status(record.get(column), title)
                        compare_field(column, title,
                            structure_status_labels.get(excel_state, '—') if excel_state else '—',
                            structure_status_labels.get(current, '—') if current else '—')

                if desired_status and desired_status != existing_bed['status']:
                    blocker = _inventory_sync_status_blocker(
                        existing_bed, desired_status, organization_active, fee_policy_exists)
                    status_changes.append({
                        'id': f'status:{int(existing_bed["id"])}', 'type': 'CHANGE_STATUS',
                        'bed_id': int(existing_bed['id']), 'room_id': int(existing_bed['room_id']),
                        'bed_number': str(existing_bed['bed_number']),
                        'building_id': int(existing_bed['building_id']),
                        'floor_id': int(existing_bed['floor_id']),
                        'block_id': int(existing_bed['block_id']) if existing_bed.get('block_id') is not None else None,
                        'room_number': str(existing_bed['room_number']),
                        'current_status': existing_bed['status'],
                        'target_status': desired_status, 'label': current_bed_label,
                        'row_numbers': [index], 'dependencies': [], 'applicable': blocker is None,
                        'blocked_reason': blocker, 'selected_by_default': False,
                    })
                continue

            # A new bed row may still reference an existing room. Compare the
            # room-level columns as well; these values are not silently written
            # back into an existing room by a bed import.
            if room_info.get('room_id') is not None:
                current_room = rooms_by_id.get(int(room_info['room_id'])) or {}
                room_label = (f'{room_info.get("building_name", "")} · этаж {room_info.get("floor_number", "")} · '
                              f'комната {room_info.get("room_number", "")}')
                if 'capacity' in compared_columns:
                    excel_capacity = _excel_int(record.get('capacity'), 'Вместимость')
                    if excel_capacity is not None and excel_capacity != int(current_room.get('capacity') or 0):
                        add_difference(other_field_differences, index, None, 'Вместимость комнаты',
                                       excel_capacity, current_room.get('capacity'))
                        other_field_differences[-1]['label'] = room_label
                if 'category' in compared_columns:
                    excel_category = str(record.get('category') or '').strip()
                    current_category = next((c.get('name') for c in categories
                        if c.get('id') == current_room.get('comfort_category_id')), '')
                    if norm(excel_category) != norm(current_category):
                        add_difference(other_field_differences, index, None, 'Категория комфортности',
                                       excel_category, current_category)
                        other_field_differences[-1]['label'] = room_label
                for column, title, current in (
                    ('room_status', 'Статус комнаты', room_info.get('room_status')),
                    ('floor_status', 'Статус этажа', room_info.get('floor_status')),
                    ('block_status', 'Статус блока', room_info.get('block_status')),
                ):
                    if column in compared_columns:
                        excel_state = excel_structure_status(record.get(column), title)
                        excel_label = structure_status_labels.get(excel_state, '—') if excel_state else '—'
                        current_label = structure_status_labels.get(current, '—') if current else '—'
                        if norm(excel_label) != norm(current_label):
                            add_difference(other_field_differences, index, None, title,
                                           excel_label, current_label)
                            other_field_differences[-1]['label'] = room_label
            if 'occupancy' in compared_columns:
                excel_occupied = excel_boolean(record.get('occupancy'), 'Занятость')
                if excel_occupied:
                    add_difference(occupancy_differences, index, None, 'Занятость',
                                   'Занято', 'Свободно',
                                   'Новое место создаётся свободным. Занятость устанавливается только действующим бронированием.')
                    occupancy_differences[-1]['label'] = f'{room_info.get("building_name", "")} · этаж {room_info.get("floor_number", "")} · комната {room_info.get("room_number", "")} · место {bed_number}'
            if 'has_future_booking' in compared_columns:
                excel_future = excel_boolean(record.get('has_future_booking'), 'Будущие бронирования')
                if excel_future:
                    add_difference(occupancy_differences, index, None, 'Будущие бронирования',
                                   'Да', 'Нет', 'Новое место не имеет будущих бронирований в системе.')
                    occupancy_differences[-1]['label'] = f'{room_info.get("building_name", "")} · этаж {room_info.get("floor_number", "")} · комната {room_info.get("room_number", "")} · место {bed_number}'
            if 'pool_id' in compared_columns and record.get('pool_id') is not None and str(record.get('pool_id')).strip():
                add_difference(other_field_differences, index, None, 'ID пула',
                               _excel_int(record.get('pool_id'), 'ID пула'), '—',
                               'Назначение нового места в пул через Excel-сверку не выполняется.')
                other_field_differences[-1]['label'] = f'{room_info.get("building_name", "")} · этаж {room_info.get("floor_number", "")} · комната {room_info.get("room_number", "")} · место {bed_number}'
            if 'pool_name' in compared_columns and str(record.get('pool_name') or '').strip():
                add_difference(other_field_differences, index, None, 'Название пула',
                               record.get('pool_name'), '—',
                               'Назначение нового места в пул через Excel-сверку не выполняется.')
                other_field_differences[-1]['label'] = f'{room_info.get("building_name", "")} · этаж {room_info.get("floor_number", "")} · комната {room_info.get("room_number", "")} · место {bed_number}'

            if desired_status == 'ARCHIVED':
                raise ValueError('Новое койко-место нельзя создать сразу в архиве')
            current_count = (counts_by_room.get(room_info['room_id'], 0)
                             if room_info.get('room_id') else 0)
            current_count += sum(1 for item in new_beds.values()
                if item['room_ref'] == room_ref)
            if current_count + 1 > int(room_info['capacity']):
                raise ValueError(f'Комната «{room_info["room_number"]}»: превышена вместимость {room_info["capacity"]} мест')

            number_values = _excel_tariff_numbers(record.get('tariff_numbers'))
            legacy_id = _excel_int(record.get('tariff_id'), 'ID тарифа')
            if number_values and legacy_id is not None:
                raise ValueError('Тарифы: заполните только «Номера тарифов» (без «ID тарифа»)')
            chosen_tariffs = []
            if number_values:
                for number in number_values:
                    candidates = tariffs_by_number.get(number, [])
                    if len(candidates) != 1:
                        raise ValueError(f'Номер тарифа №{number}: ' +
                            ('не найден в вашей организации' if not candidates else 'несколько совпадений'))
                    chosen_tariffs.append(candidates[0])
            elif legacy_id is not None:
                legacy = tariffs_by_id.get(legacy_id)
                if not legacy:
                    raise ValueError(f'ID тарифа (tariff_id={legacy_id}): не найден в вашей организации')
                chosen_tariffs = [legacy]
            for tariff in chosen_tariffs:
                label = f'№{tariff["tariff_number"]}' if tariff.get('tariff_number') is not None else f'ID {tariff["id"]}'
                if tariff.get('status', 'ACTIVE') != 'ACTIVE':
                    raise ValueError(f'Тариф {label}: неактивен')
                if (int(tariff['building_id']) != room_info['building_id'] or
                    tariff.get('comfort_category_id') is None or room_info['comfort_category_id'] is None or
                    int(tariff['comfort_category_id']) != room_info['comfort_category_id'] or
                    int(tariff['room_capacity']) != room_info['capacity']):
                    raise ValueError(f'Тариф {label}: не соответствует общежитию, категории комфортности или вместимости ({room_info["capacity"]})')
            resolved_gender = _static_inventory_gender(gender, *_room_parent_genders(room_info))
            new_beds[(room_ref, bed_number.casefold())] = {
                'bed_number': bed_number, 'gender_policy': gender, 'resolved_gender_policy': resolved_gender,
                'tariff_ids': [int(t['id']) for t in chosen_tariffs],
                'desired_status': desired_status or 'DRAFT', 'room_ref': room_ref,
                'room_info': room_info, 'row_number': index,
            }
            if room_info.get('room_action_id'):
                new_rooms[room_info['room_action_id']]['row_numbers'].append(index)
            if room_info.get('block_action_id'):
                new_blocks[room_info['block_action_id']]['row_numbers'].append(index)
            if room_info.get('floor_action_id'):
                new_floors[room_info['floor_action_id']]['row_numbers'].append(index)
        except ValueError as exc:
            add_error(index, str(exc))

    actions = []
    used_room_action_ids = {item['room_ref'][1] for item in new_beds.values()
                            if item['room_ref'][0] == 'new'}
    used_rooms = [new_rooms[key] for key in used_room_action_ids if key in new_rooms]
    used_block_action_ids = {item['block_action_id'] for item in used_rooms if item.get('block_action_id')}
    used_floor_action_ids = {item['floor_action_id'] for item in used_rooms if item.get('floor_action_id')}
    used_floor_action_ids.update(item['floor_action_id'] for item in new_blocks.values()
                                 if item['id'] in used_block_action_ids and item.get('floor_action_id'))

    for action_id in sorted(used_floor_action_ids):
        item = new_floors[action_id]
        actions.append({**item, 'label': f'Этаж {item["floor_number"]} · {item["building_name"]}',
                        'category': 'structure', 'dependencies': [], 'applicable': True,
                        'selected_by_default': True})
    for action_id in sorted(used_block_action_ids):
        item = new_blocks[action_id]
        deps = [item['floor_action_id']] if item.get('floor_action_id') else []
        actions.append({**item, 'label': f'Блок «{item["name"]}» · {item["building_name"]}, этаж {item["floor_number"]}',
                        'category': 'structure', 'dependencies': deps, 'applicable': True,
                        'selected_by_default': True})
    for action_id in sorted(used_room_action_ids):
        item = new_rooms[action_id]
        deps = [value for value in (item.get('floor_action_id'), item.get('block_action_id')) if value]
        actions.append({**item, 'label': f'Комната {item["room_number"]} · {item["building_name"]}, этаж {item["floor_number"]}',
                        'category': 'structure', 'dependencies': deps, 'applicable': True,
                        'selected_by_default': True})

    new_bed_action_ids = {}
    for (room_ref, bed_number_norm), item in sorted(new_beds.items(), key=lambda pair: (str(pair[0][0]), pair[0][1])):
        room_info = item['room_info']
        room_action_id = room_ref[1] if room_ref[0] == 'new' else None
        room_caption = f'комната {room_info["room_number"]}'
        bed_action_id = f'bed:{room_action_id or room_info["room_id"]}:{bed_number_norm}'
        new_bed_action_ids[(room_ref, bed_number_norm)] = bed_action_id
        deps = [room_action_id] if room_action_id else []
        actions.append({
            'id': bed_action_id, 'type': 'ADD_BED', 'category': 'beds',
            'bed_number': item['bed_number'], 'gender_policy': item['gender_policy'],
            'resolved_gender_policy': item['resolved_gender_policy'],
            'tariff_ids': item['tariff_ids'], 'room_id': room_info.get('room_id'),
            'room_action_id': room_action_id, 'row_numbers': [item['row_number']],
            'label': (f'Место {item["bed_number"]} · {room_info["building_name"]}, '
                      f'этаж {room_info["floor_number"]}, {room_caption}'),
            'dependencies': deps, 'applicable': True, 'selected_by_default': True,
        })
        if item['desired_status'] != 'DRAFT':
            blocker = _inventory_sync_new_bed_status_blocker(
                room_info, item['desired_status'], item['tariff_ids'],
                organization_active, fee_policy_exists, item['gender_policy'])
            actions.append({
                'id': f'new-status:{bed_action_id}', 'type': 'SET_NEW_BED_STATUS',
                'category': 'statuses', 'bed_action_id': bed_action_id,
                'target_status': item['desired_status'], 'current_status': 'DRAFT',
                'row_numbers': [item['row_number']], 'label': (
                    f'{room_info["building_name"]} · этаж {room_info["floor_number"]} · '
                    f'комната {room_info["room_number"]} · место {item["bed_number"]}'),
                'dependencies': [bed_action_id], 'applicable': blocker is None,
                'blocked_reason': blocker, 'selected_by_default': False,
            })

    for item in status_changes:
        item['category'] = 'statuses'
        actions.append(item)

    seen_existing = {(room_ref[1], bed_number) for (room_ref, bed_number) in seen_beds
                     if room_ref[0] == 'existing'}
    unmatched = []
    if not row_errors:
        for item in existing_beds:
            key = (int(item['room_id']), norm(item['bed_number']))
            if key in seen_existing:
                continue
            unmatched.append({
                'id': int(item['id']), 'label': (f'{item["building_name"]} · этаж {item["floor_number"]} · '
                    f'{"блок " + str(item["block_name"]) + " · " if item.get("block_name") else ""}'
                    f'комната {item["room_number"]} · место {item["bed_number"]}'),
                'status': item['status'],
            })
        unmatched.sort(key=lambda x: x['label'])
    summary = {
        'status_changes': sum(a['type'] == 'CHANGE_STATUS' for a in actions),
        'floors_to_add': sum(a['type'] == 'ADD_FLOOR' for a in actions),
        'blocks_to_add': sum(a['type'] == 'ADD_BLOCK' for a in actions),
        'rooms_to_add': sum(a['type'] == 'ADD_ROOM' for a in actions),
        'beds_to_add': sum(a['type'] == 'ADD_BED' for a in actions),
        'new_bed_status_changes': sum(a['type'] == 'SET_NEW_BED_STATUS' for a in actions),
        'occupancy_differences': len(occupancy_differences),
        'other_field_differences': len(other_field_differences),
        'row_errors': len(row_errors), 'not_in_file': len(unmatched),
    }
    summary['total_differences'] = (
        summary['status_changes'] + summary['new_bed_status_changes'] +
        summary['occupancy_differences'] + summary['other_field_differences'] +
        summary['floors_to_add'] + summary['blocks_to_add'] +
        summary['rooms_to_add'] + summary['beds_to_add'] +
        summary['row_errors'] + summary['not_in_file'])
    warnings = []
    if not has_status_column:
        warnings.append('В файле нет столбца «Статус койко-места»: существующие статусы не сверяются. Добавьте столбец для сравнения статусов.')
    warnings.append('Койко-места, присутствующие в реестре, но отсутствующие в Excel, не архивируются и не изменяются автоматически.')
    if occupancy_differences:
        warnings.append('Расхождения занятости и будущих бронирований отображаются для проверки. Источник истины — активные периоды бронирования в системе; Excel не меняет занятость.')
    if other_field_differences:
        warnings.append('Остальные расхождения полей отображаются в таблице. Через этот сценарий применяются только изменения статусов и добавление новых объектов.')
    if row_errors:
        warnings.append('Список мест, отсутствующих в Excel, не формируется, пока в файле остаются ошибки строк.')
    return {
        'summary': summary, 'actions': actions,
        'occupancy_differences': occupancy_differences[:1000],
        'total_occupancy_differences': len(occupancy_differences),
        'occupancy_differences_truncated': len(occupancy_differences) > 1000,
        'other_field_differences': other_field_differences[:1000],
        'total_other_field_differences': len(other_field_differences),
        'other_field_differences_truncated': len(other_field_differences) > 1000,
        'row_errors': row_errors[:500], 'total_row_errors': len(row_errors),
        'unmatched_current_beds': unmatched[:200],
        'unmatched_current_beds_truncated': len(unmatched) > 200,
        'warnings': warnings, 'excel_rows': len(raw_rows), 'has_status_column': has_status_column,
    }


@app.post('/api/admin/beds/import')
async def import_beds_excel(
    file: UploadFile = File(...),
    db: Session = Depends(db_session),
    u: dict = Depends(current_user),
):
    """Atomic import: look up buildings/floors; create missing blocks and rooms.

    User-facing tariff_numbers are organization-local tariff numbers. The old
    global tariff_id column is accepted only for backward compatibility.
    Beds remain DRAFT even when newly created blocks/rooms become ACTIVE.
    """
    oid = org_admin(u)
    if not file.filename or not file.filename.lower().endswith('.xlsx'):
        fail('Загрузите Excel-файл .xlsx')
    raw = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        fail('Файл превышает ограничение загрузки', 413)
    from openpyxl import load_workbook
    try:
        validate_xlsx_container(raw)
        book = load_workbook(io.BytesIO(raw), read_only=True, data_only=True)
        try:
            sheet = book['Места'] if 'Места' in book.sheetnames else book.active
            columns, raw_rows = _read_bed_import_sheet(sheet)
            if 'room_id' not in columns and not {'building', 'floor', 'room_number'}.issubset(columns):
                raise ValueError('Укажите «Общежитие», «Этаж», «Номер комнаты» (или ID комнаты)')
        finally:
            book.close()
    except ValueError as exc:
        return {'ok': False, 'imported': 0, 'total_errors': 1,
                'errors': [{'row': 1, 'error': str(exc)}]}
    except Exception:
        fail('Некорректный XLSX. Проверьте файл и заголовки столбцов')
    if len(raw_rows) > MAX_IMPORT_ROWS:
        fail(f'Превышен лимит строк: {MAX_IMPORT_ROWS}')
    if not raw_rows:
        return {'ok': False, 'imported': 0, 'total_errors': 1,
                'errors': [{'row': 2, 'error': 'Нет строк для импорта'}]}

    buildings = rows(db, """SELECT id,code,name,building_layout,gender_policy FROM dorm_booking.buildings
        WHERE organization_id=:o""", o=oid)
    floors = rows(db, """SELECT id,building_id,floor_number,status,gender_policy FROM dorm_booking.floors
        WHERE organization_id=:o""", o=oid)
    blocks = rows(db, """SELECT id,building_id,floor_id,name,code,status,gender_policy FROM dorm_booking.blocks
        WHERE organization_id=:o""", o=oid)
    categories = rows(db, """SELECT id,name,is_active FROM dorm_booking.comfort_categories
        WHERE organization_id=:o""", o=oid)
    rooms = rows(db, """SELECT id,building_id,floor_id,block_id,room_number,capacity,
        comfort_category_id,gender_policy FROM dorm_booking.rooms WHERE organization_id=:o""", o=oid)
    existing_rooms = {int(item['id']): item for item in rooms}
    buildings_by_id = {int(item['id']): item for item in buildings}
    floors_by_id = {int(item['id']): item for item in floors}
    blocks_by_id = {int(item['id']): item for item in blocks}
    all_tariffs = rows(db, """SELECT id,tariff_number,building_id,comfort_category_id,
        room_capacity,status FROM dorm_booking.tariffs WHERE organization_id=:o""", o=oid)
    tariffs_by_id = {int(t['id']): t for t in all_tariffs}
    tariffs_by_number = {}
    for tariff in all_tariffs:
        if tariff.get('tariff_number') is not None:
            tariffs_by_number.setdefault(int(tariff['tariff_number']), []).append(tariff)
    existing_beds = rows(db, """SELECT room_id,bed_number,status FROM dorm_booking.beds
        WHERE organization_id=:o""", o=oid)
    taken = {(int(b['room_id']), str(b['bed_number']).strip().casefold()) for b in existing_beds}
    counts = {}
    for bed in existing_beds:
        if bed['status'] != 'ARCHIVED':
            counts[int(bed['room_id'])] = counts.get(int(bed['room_id']), 0) + 1
    errors, prepared, new_rooms, new_blocks, seen = [], [], {}, {}, set()
    allowed_bed_gender = {**IMPORT_GENDER_VALUES, **reference_input_values(db, 'gender_policy')}

    def one(items, what, predicate):
        found = [item for item in items if predicate(item)]
        if len(found) != 1:
            raise ValueError(f'{what}: ' + ('не найдено' if not found else 'несколько совпадений; уточните значение'))
        return found[0]

    for index, record in raw_rows:
        try:
            bed_number = _excel_bed_number(record.get('bed_number'))
            gender = _excel_choice(record.get('gender_policy'), allowed_bed_gender) or 'ANY'
            if gender not in ('ANY', 'MALE', 'FEMALE'):
                raise ValueError(f'Пол: «{record.get("gender_policy")}» - мужчины, женщины или без ограничений')
            raw_id = record.get('room_id')
            if raw_id is not None and str(raw_id).strip():
                room_id = _excel_int(raw_id, 'ID комнаты', True)
                room = existing_rooms.get(room_id)
                if not room:
                    raise ValueError(f'ID комнаты: {room_id} - комната организации не найдена')
                key = ('existing', room_id)
                capacity = int(room['capacity'])
                category = int(room['comfort_category_id']) if room.get('comfort_category_id') is not None else None
                building_id = int(room['building_id']) if room.get('building_id') is not None else None
            else:
                building_name = str(record.get('building') or '').strip()
                if not building_name:
                    raise ValueError('Общежитие: укажите название, код или ID')
                building = one(buildings, 'Общежитие', lambda b: building_name.casefold() in
                               {str(b['name']).strip().casefold(), str(b['code']).strip().casefold(), str(b['id'])})
                building_id = int(building['id'])
                floor_no = _excel_int(record.get('floor'), 'Этаж', True)
                floor = one(floors, 'Этаж', lambda f: int(f['building_id']) == building_id
                            and int(f['floor_number']) == floor_no)
                floor_id = int(floor['id'])
                block_name = str(record.get('block') or '').strip()
                block_ref = None
                if block_name:
                    if len(block_name) > 150:
                        raise ValueError('Блок: название не может превышать 150 символов')
                    if building.get('building_layout') == 'CORRIDOR':
                        raise ValueError('Блок: в коридорном общежитии блоки не предусмотрены')
                    matches = [b for b in blocks if int(b['floor_id']) == floor_id and
                               block_name.casefold() in {str(b['name']).strip().casefold(),
                                                         str(b['code']).strip().casefold(), str(b['id'])}]
                    if len(matches) > 1:
                        raise ValueError(f'Блок «{block_name}»: несколько совпадений на этаже')
                    if matches:
                        block_ref = int(matches[0]['id'])
                    else:
                        block_ref = ('auto_block', building_id, floor_id, block_name.casefold())
                        new_blocks[block_ref] = (building_id, floor_id, block_name)
                room_number = str(record.get('room_number') or '').strip()
                if not room_number or len(room_number) > 64:
                    raise ValueError('Номер комнаты: заполните номер длиной не более 64 символов')
                same_number = [r for r in rooms if int(r['floor_id']) == floor_id and
                               str(r['room_number']).strip().casefold() == room_number.casefold()]
                found = [r for r in same_number if r['block_id'] == block_ref]
                if block_ref is None and not found and any(r['block_id'] is not None for r in same_number):
                    raise ValueError(f'Комната «{room_number}» уже есть в блоке: уточните столбец «Блок»')
                if len(found) > 1:
                    raise ValueError(f'Комната «{room_number}»: несколько совпадений')
                category_raw = str(record.get('category') or '').strip()
                cap_value = _excel_int(record.get('capacity'), 'Вместимость')
                cat = None
                if category_raw:
                    cat = one(categories, 'Категория комфортности', lambda c: category_raw.casefold() in
                              {str(c['name']).strip().casefold(), str(c['id'])})
                if found:
                    room = found[0]
                    room_id = int(room['id'])
                    key = ('existing', room_id)
                    capacity = int(room['capacity'])
                    category = int(room['comfort_category_id']) if room.get('comfort_category_id') is not None else None
                    if cap_value is not None and cap_value != capacity:
                        raise ValueError(f'Комната «{room_number}»: вместимость {cap_value} не совпадает с БД ({capacity})')
                    if cat and int(cat['id']) != category:
                        raise ValueError(f'Комната «{room_number}»: категория комфортности отличается от БД')
                else:
                    if cap_value is None or not 1 <= cap_value <= 50:
                        raise ValueError(f'Комната «{room_number}» отсутствует: укажите вместимость 1–50')
                    if not cat or not cat['is_active']:
                        raise ValueError(f'Комната «{room_number}» отсутствует: укажите действующую категорию')
                    key = ('new', building_id, floor_id, block_ref, room_number.casefold())
                    capacity, category, room_id = cap_value, int(cat['id']), None
                    details = (building_id, floor_id, block_ref, room_number, capacity, category)
                    if key in new_rooms and new_rooms[key] != details:
                        raise ValueError(f'Комната «{room_number}»: конфликт вместимости или категории в Excel')
                    new_rooms[key] = details
                    if block_ref is not None:
                        siblings = {r['id'] for r in rooms if r['block_id'] == block_ref}
                        added = sum(1 for k in new_rooms if k[0] == 'new' and k[3] == block_ref)
                        if len(siblings) + added > 4:
                            raise ValueError(f'Блок «{block_name}»: допускается максимум 4 комнаты')

            if room_id is not None:
                current_room = existing_rooms[room_id]
                policy_floor = current_room.get('floor_id')
                policy_block = current_room.get('block_id')
                policy_room = current_room.get('gender_policy')
            else:
                policy_floor, policy_block, policy_room = floor_id, block_ref, None
            _static_inventory_gender(gender,
                buildings_by_id.get(building_id, {}).get('gender_policy'),
                floors_by_id.get(policy_floor, {}).get('gender_policy'),
                blocks_by_id.get(policy_block, {}).get('gender_policy'), policy_room)

            # New template: organization-local tariff numbers (may be a comma-separated list).
            # Legacy global tariff ID column is kept only for older workbooks.
            number_values = _excel_tariff_numbers(record.get('tariff_numbers'))
            legacy_id = _excel_int(record.get('tariff_id'), 'ID тарифа')
            if number_values and legacy_id is not None:
                raise ValueError('Тарифы: заполните только «Номера тарифов» (без «ID тарифа»)')
            chosen_tariffs = []
            if number_values:
                for number in number_values:
                    candidates = tariffs_by_number.get(number, [])
                    if len(candidates) != 1:
                        raise ValueError(f'Номер тарифа №{number}: ' +
                                         ('не найден в вашей организации' if not candidates else 'несколько совпадений'))
                    chosen_tariffs.append(candidates[0])
            elif legacy_id is not None:
                legacy = tariffs_by_id.get(legacy_id)
                if not legacy:
                    raise ValueError(f'ID тарифа (tariff_id={legacy_id}): не найден в вашей организации')
                chosen_tariffs = [legacy]
            for tariff in chosen_tariffs:
                label = f'№{tariff["tariff_number"]}' if tariff.get('tariff_number') is not None else f'ID {tariff["id"]}'
                if tariff.get('status', 'ACTIVE') != 'ACTIVE':
                    raise ValueError(f'Тариф {label}: неактивен')
                if (int(tariff['building_id']) != building_id or
                    tariff['comfort_category_id'] is None or category is None or
                    int(tariff['comfort_category_id']) != category or
                    int(tariff['room_capacity']) != capacity):
                    raise ValueError(f'Тариф {label}: не соответствует общежитию, категории комфортности или вместимости ({capacity})')
            tariff_ids = [int(t['id']) for t in chosen_tariffs]
            unique = (key, bed_number.casefold())
            if unique in seen or (room_id is not None and (room_id, bed_number.casefold()) in taken):
                raise ValueError(f'Номер койко-места «{bed_number}»: уже существует в комнате или файле')
            seen.add(unique)
            counts[key] = counts.get(key, counts.get(room_id, 0) if room_id else 0) + 1
            if counts[key] > capacity:
                raise ValueError(f'Комната: превышена вместимость {capacity} мест')
            prepared.append((key, bed_number, gender, tariff_ids))
        except ValueError as exc:
            errors.append({'row': index, 'error': str(exc)})
    if errors:
        return {'ok': False, 'imported': 0, 'created_rooms': 0, 'created_blocks': 0,
                'total_errors': len(errors), 'errors': errors[:100]}

    try:
        created_rooms, created_blocks = {}, {}
        # Lock floors in sorted order so competing Excel uploads do not create two
        # blocks/rooms on the same floor; uniqueness constraints remain authoritative.
        touched = {data[1] for data in new_rooms.values()} | {data[1] for data in new_blocks.values()}
        for floor_id in sorted(touched):
            db.execute(text("""SELECT id FROM dorm_booking.floors
                WHERE id=:id AND organization_id=:org FOR UPDATE"""), {'id': floor_id, 'org': oid})
        for key, (building_id, floor_id, name) in new_blocks.items():
            block_id = scalar(db, """INSERT INTO dorm_booking.blocks
                 (organization_id,building_id,floor_id,name,gender_policy,status)
                 VALUES (:org,:building,:floor,:name,'ANY','ACTIVE') RETURNING id""",
                 org=oid, building=building_id, floor=floor_id, name=name)
            code = f'SYS_BLOCK_{block_id}'
            if scalar(db, """SELECT 1 FROM dorm_booking.blocks
                 WHERE building_id=:building AND code=:code""", building=building_id, code=code):
                code = 'SYS_BLOCK_' + secrets.token_hex(10).upper()
            db.execute(text('UPDATE dorm_booking.blocks SET code=:code WHERE id=:id AND organization_id=:org'),
                       {'code': code, 'id': block_id, 'org': oid})
            created_blocks[key] = block_id
        for key, (building_id, floor_id, block_ref, number, capacity, category) in new_rooms.items():
            block_id = created_blocks[block_ref] if isinstance(block_ref, tuple) else block_ref
            rid = scalar(db, """INSERT INTO dorm_booking.rooms
                 (organization_id,building_id,floor_id,block_id,comfort_category_id,
                  room_number,capacity,gender_policy,status)
                 VALUES (:o,:b,:f,:block,:category,:num,:capacity,'ANY','ACTIVE') RETURNING id""",
                 o=oid, b=building_id, f=floor_id, block=block_id,
                 category=category, num=number, capacity=capacity)
            created_rooms[key] = rid
        for key, bed_number, gender, tariff_ids in prepared:
            room_id = key[1] if key[0] == 'existing' else created_rooms[key]
            if not tariff_ids:
                db.execute(text("""INSERT INTO dorm_booking.beds
                    (organization_id,room_id,bed_number,gender_policy,status)
                    VALUES (:org,:room,:number,:gender,'DRAFT')"""),
                    {'org': oid, 'room': room_id, 'number': bed_number, 'gender': gender})
                continue
            bed_id = scalar(db, """INSERT INTO dorm_booking.beds
                (organization_id,room_id,bed_number,gender_policy,tariff_id,status)
                VALUES (:org,:room,:number,:gender,:tariff,'DRAFT') RETURNING id""",
                org=oid, room=room_id, number=bed_number, gender=gender,
                tariff=tariff_ids[0])
            for tariff_id in tariff_ids:
                db.execute(text("""
                    INSERT INTO dorm_booking.bed_tariff_links
                        (organization_id, bed_id, tariff_id)
                    VALUES (:org, :bed, :tariff)
                    ON CONFLICT (bed_id, tariff_id) DO NOTHING
                """), {
                    'org': oid,
                    'bed': bed_id,
                    'tariff': tariff_id
                })
        log(db, u, 'IMPORT_BEDS', 'beds', None, 'Импорт койко-мест из Excel',
            {'count': len(prepared), 'created_rooms': len(created_rooms),
             'created_blocks': len(created_blocks),
             'assigned_tariff_links': sum(len(items[3]) for items in prepared)})
        db.commit()
        return {'ok': True, 'imported': len(prepared), 'created_rooms': len(created_rooms),
                'created_blocks': len(created_blocks),
                'assigned_tariffs': sum(bool(items[3]) for items in prepared),
                'assigned_tariff_links': sum(len(items[3]) for items in prepared), 'errors': []}
    except SQLAlchemyError as exc:
        db.rollback()
        # During Excel import report the exact uniqueness cause.  A generic 409
        # conceals both stale ID sequences and other conflicting DB constraints.
        if isinstance(exc, IntegrityError):
            original = getattr(exc, 'orig', None)
            state = getattr(original, 'sqlstate', None) or getattr(original, 'pgcode', None)
            diag = getattr(original, 'diag', None)
            constraint = getattr(diag, 'constraint_name', None)
            if state == '23505':
                known_conflicts = {
                    'uq_bed_room_number': 'Койко-место с таким номером уже существует в выбранной комнате.',
                    'uq_room_in_block': 'Комната с таким номером уже существует в выбранном блоке.',
                    'uq_room_without_block': 'Комната с таким номером уже существует на выбранном этаже.',
                    'uq_block_building_code': 'Код блока уже существует в этом общежитии.',
                    'bed_tariff_links_pk': 'Связь койко-места и тарифа уже существует. Проверьте триггер trg_sync_imported_bed_tariff и версию backend.',
                }
                if constraint in known_conflicts:
                    raise HTTPException(status_code=409, detail='Импорт койко-мест: ' + known_conflicts[constraint]) from exc
                if constraint in {'beds_pkey', 'rooms_pkey', 'blocks_pkey'}:
                    table = constraint.removesuffix('_pkey')
                    raise HTTPException(
                        status_code=409,
                        detail=f'Импорт койко-мест: конфликт ID в таблице {table}. '
                               'Возможно, после ручного переноса CSV отстаёт последовательность ID. '
                               'Проверьте приложенный SQL_диагностика_ID_v6_45.sql.'
                    ) from exc
                # The constraint name is safe diagnostics; never include DB values
                # from diag.message_detail (which may contain personal data).
                if constraint and re.fullmatch(r'[a-zA-Z0-9_]{1,100}', constraint):
                    raise HTTPException(
                        status_code=409,
                        detail=f'Импорт койко-мест: конфликт уникальности PostgreSQL ({constraint}). '
                               'Проверьте ранее загруженные блоки, комнаты и номера мест.'
                    ) from exc
        raise wrap_db_error(exc)


class InventoryReconciliationApplyIn(BaseModel):
    batch_id: int = Field(gt=0)
    selected_action_ids: list[str] = Field(min_length=1, max_length=20000)


@app.post('/api/admin/inventory/reconcile/preview')
async def preview_inventory_reconciliation(
    file: UploadFile = File(...),
    db: Session = Depends(db_session),
    u: dict = Depends(current_user),
):
    """Prepare a reviewable Excel-vs-registry diff; no inventory is changed here."""
    org_id = org_admin(u)
    if not file.filename or not file.filename.lower().endswith('.xlsx'):
        fail('Загрузите Excel-файл .xlsx')
    raw = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        fail('Файл превышает ограничение загрузки', 413)
    from openpyxl import load_workbook
    try:
        validate_xlsx_container(raw)
        book = load_workbook(io.BytesIO(raw), read_only=True, data_only=True)
        try:
            parsed = one_c_sync.parse_book(book, MAX_IMPORT_ROWS)
        finally:
            book.close()
    except ValueError as exc:
        return {'ok': False, 'summary': {}, 'actions': [],
                'row_errors': [{'row': 1, 'error': str(exc)}], 'total_row_errors': 1,
                'warnings': [], 'excel_rows': 0}
    except Exception:
        fail('Некорректный XLSX. Проверьте файл и заголовки столбцов')
    try:
        if not scalar(db, "SELECT to_regclass('dorm_booking.inventory_sync_previews') IS NOT NULL AND to_regprocedure('dorm_booking.sync_1c_period(bigint,bigint,bigint,date,date)') IS NOT NULL"):
            fail('Выполните миграцию v7.7 для сверки 1С.', 503)
        plan = one_c_sync.make_plan(db, org_id, parsed, rows, scalar, _build_inventory_reconciliation_plan)
        db.execute(text("""DELETE FROM dorm_booking.inventory_sync_previews
            WHERE (status IN ('APPLIED','EXPIRED') AND created_at < now()-interval '7 days')
               OR expires_at < now()-interval '1 day'"""))
        batch_id = scalar(db, """INSERT INTO dorm_booking.inventory_sync_previews
            (organization_id,created_by_user_id,source_filename,source_sha256,preview,expires_at)
            VALUES (:org,:actor,:filename,:sha,CAST(:preview AS jsonb),now()+interval '30 minutes')
            RETURNING id""", org=org_id, actor=u['id'], filename=file.filename[:255],
            sha=hashlib.sha256(raw).hexdigest(), preview=json.dumps(plan, ensure_ascii=False))
        db.commit()
        return {'ok': True, 'batch_id': int(batch_id), 'file_name': file.filename,
                'expires_in_minutes': 30, **plan}
    except HTTPException:
        db.rollback()
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


@app.post('/api/admin/inventory/reconcile/apply')
def apply_inventory_reconciliation(
    body: InventoryReconciliationApplyIn,
    db: Session = Depends(db_session),
    u: dict = Depends(current_user),
):
    """Apply only explicitly selected preview actions in one transaction."""
    org_id = org_admin(u)
    selected_ids = list(dict.fromkeys(body.selected_action_ids))
    try:
        batch = row(db, """SELECT id,organization_id,created_by_user_id,source_filename,preview,status,
            (expires_at>now()) AS not_expired
            FROM dorm_booking.inventory_sync_previews
            WHERE id=:id AND organization_id=:org FOR UPDATE""",
            id=body.batch_id, org=org_id)
        if not batch:
            fail('Предпросмотр сверки не найден или принадлежит другой организации', 404)
        if batch['status'] != 'PENDING':
            fail('Этот предпросмотр уже применён или закрыт. Загрузите Excel ещё раз.', 409)
        if not batch['not_expired']:
            db.execute(text("UPDATE dorm_booking.inventory_sync_previews SET status='EXPIRED' WHERE id=:id"),
                       {'id': body.batch_id})
            db.commit()
            fail('Срок действия предпросмотра истёк. Загрузите Excel ещё раз.', 409)
        plan = batch['preview']
        if isinstance(plan, str):
            plan = json.loads(plan)
        if plan.get('source') != '1C':
            fail('Устаревший формат сверки. Загрузите исходный файл 1С.', 409)
        # MVP: serialize inventory/booking writers during confirmed reconciliation.
        # This also prevents phantoms from concurrent inserts while checking the preview.
        db.execute(text("""LOCK TABLE dorm_booking.users, dorm_booking.beds,
            dorm_booking.bed_periods, dorm_booking.bookings, dorm_booking.quota_slot_periods,
            dorm_booking.tariffs, dorm_booking.bed_tariff_links, dorm_booking.rooms,
            dorm_booking.floors, dorm_booking.blocks, dorm_booking.quota_pool_beds,
            dorm_booking.quota_pools IN SHARE ROW EXCLUSIVE MODE"""))
        actions = plan.get('actions') or []
        actions_by_id = {item['id']: item for item in actions}
        if len(selected_ids) != len(body.selected_action_ids) or any(item not in actions_by_id for item in selected_ids):
            fail('В запросе есть повторяющиеся или неизвестные действия. Выполните сверку заново.', 422)
        selected = [actions_by_id[item] for item in selected_ids]
        selected_set = set(selected_ids)
        for action in selected:
            if action.get('applicable') is False:
                fail(f"Нельзя применить действие «{action.get('label','')}»: {action.get('blocked_reason') or 'операция недоступна'}", 409)
            missing = [dependency for dependency in action.get('dependencies', [])
                       if dependency not in selected_set]
            if missing:
                fail(f"Для действия «{action.get('label','')}» необходимо также выбрать связанные добавления.", 409)

        # Manual 1C actions additionally protect the observed occupancy and pool membership.
        for action in selected:
            if action.get('type') == 'ONE_C_OCCUPANCY' and action.get('expected_occupancy_status') is not None:
                live = _onec_bed_registry_row(db, org_id, int(action['bed_id']))
                if not live or live.get('occupancy_status') != action['expected_occupancy_status'] or live.get('pool_id') is not None:
                    fail('Занятость или принадлежность к пулу изменилась. Обновите реестр 1С.', 409)
                if action.get('target') and not scalar(db, """SELECT EXISTS(SELECT 1 FROM dorm_booking.users
                    WHERE id=:uid AND organization_id=:org AND status='ACTIVE' AND deleted_at IS NULL)""",
                    uid=action['target']['user_id'], org=org_id):
                    fail('Пользователь больше не активен', 409)
        # Revalidate and lock existing beds before making any changes.
        status_actions = [a for a in selected if a['type'] == 'CHANGE_STATUS']
        organization = row(db, """SELECT status,platform_blocked_at FROM dorm_booking.organizations
            WHERE id=:org""", org=org_id) or {}
        organization_active = organization.get('status') == 'ACTIVE' and not organization.get('platform_blocked_at')
        if not organization_active and any(a.get('expected_occupancy_status') is not None for a in selected):
            fail('Организация коннектора отключена', 409)
        fee_policy_exists = bool(scalar(db, """SELECT EXISTS(SELECT 1 FROM dorm_booking.booking_fee_policies
            WHERE organization_id=:org)""", org=org_id))
        for action in status_actions:
            bed_id = int(action['bed_id'])
            live_bed = _inventory_sync_live_bed(db, org_id, bed_id)
            if (not live_bed or live_bed['status'] != action['current_status'] or
                int(live_bed['room_id']) != int(action['room_id']) or
                str(live_bed['bed_number']).strip().casefold() != str(action['bed_number']).strip().casefold() or
                int(live_bed['building_id']) != int(action['building_id']) or
                int(live_bed['floor_id']) != int(action['floor_id']) or
                (int(live_bed['block_id']) if live_bed.get('block_id') is not None else None) != action.get('block_id') or
                str(live_bed['room_number']).strip().casefold() != str(action['room_number']).strip().casefold()):
                fail('Реестр изменился после предпросмотра. Загрузите Excel и выполните сверку повторно.', 409)
            blocker = _inventory_sync_status_blocker(
                live_bed, action['target_status'], organization_active, fee_policy_exists)
            if blocker:
                fail(f"Нельзя изменить статус места: {blocker}", 409)

        building_ids = sorted({int(a['building_id']) for a in selected
                               if a['type'] in ('ADD_FLOOR','ADD_BLOCK','ADD_ROOM')})
        if building_ids:
            locked_buildings = rows(db, """SELECT id,building_layout,total_floors
                FROM dorm_booking.buildings
                WHERE organization_id=:org AND id=ANY(:ids) ORDER BY id FOR UPDATE""",
                org=org_id, ids=building_ids)
            if len(locked_buildings) != len(building_ids):
                fail('Одно из общежитий больше не доступно. Выполните сверку повторно.', 409)
            locked_by_id = {int(item['id']): item for item in locked_buildings}
            for action in selected:
                if action['type'] == 'ADD_FLOOR':
                    total = locked_by_id[int(action['building_id'])].get('total_floors')
                    if total is not None and int(action['floor_number']) > int(total):
                        fail('Этажность общежития изменилась после предпросмотра. Выполните сверку повторно.', 409)
                if action['type'] == 'ADD_BLOCK' and locked_by_id[int(action['building_id'])].get('building_layout') == 'CORRIDOR':
                    fail('Планировка общежития изменилась на коридорную. Добавление блока отменено.', 409)

        created_floors, created_blocks, created_rooms, created_beds = {}, {}, {}, {}
        counts = {'floors': 0, 'blocks': 0, 'rooms': 0, 'beds': 0,
                  'status_changes': 0, 'published': 0}

        for action in selected:
            if action['type'] != 'ADD_FLOOR':
                continue
            exists = row(db, """SELECT id FROM dorm_booking.floors
                WHERE organization_id=:org AND building_id=:building AND floor_number=:number
                FOR UPDATE""", org=org_id, building=action['building_id'], number=action['floor_number'])
            if exists:
                fail('Этаж появился в реестре после предпросмотра. Выполните сверку повторно.', 409)
            floor_id = scalar(db, """INSERT INTO dorm_booking.floors
                (organization_id,building_id,floor_number,status)
                VALUES (:org,:building,:number,'ACTIVE') RETURNING id""",
                org=org_id, building=action['building_id'], number=action['floor_number'])
            created_floors[action['id']] = int(floor_id)
            counts['floors'] += 1

        for action in selected:
            if action['type'] != 'ADD_BLOCK':
                continue
            floor_id = (created_floors[action['floor_action_id']]
                        if action.get('floor_action_id') else int(action['floor_id']))
            exists = row(db, """SELECT id FROM dorm_booking.blocks
                WHERE organization_id=:org AND floor_id=:floor
                  AND lower(btrim(name))=lower(:name) FOR UPDATE""",
                org=org_id, floor=floor_id, name=action['name'])
            if exists:
                fail('Блок появился в реестре после предпросмотра. Выполните сверку повторно.', 409)
            code = 'SYNC_BLOCK_' + secrets.token_hex(10).upper()
            block_id = scalar(db, """INSERT INTO dorm_booking.blocks
                (organization_id,building_id,floor_id,code,name,gender_policy,status)
                VALUES (:org,:building,:floor,:code,:name,'ANY','ACTIVE') RETURNING id""",
                org=org_id, building=action['building_id'], floor=floor_id,
                code=code, name=action['name'])
            created_blocks[action['id']] = int(block_id)
            counts['blocks'] += 1

        for action in selected:
            if action['type'] != 'ADD_ROOM':
                continue
            floor_id = (created_floors[action['floor_action_id']]
                        if action.get('floor_action_id') else int(action['floor_id']))
            block_id = (created_blocks[action['block_action_id']]
                        if action.get('block_action_id') else action.get('block_id'))
            exists = row(db, """SELECT id FROM dorm_booking.rooms
                WHERE organization_id=:org AND floor_id=:floor
                  AND block_id IS NOT DISTINCT FROM :block
                  AND lower(btrim(room_number))=lower(:number) FOR UPDATE""",
                org=org_id, floor=floor_id, block=block_id, number=action['room_number'])
            if exists:
                fail('Комната появилась в реестре после предпросмотра. Выполните сверку повторно.', 409)
            if not row(db, """SELECT id FROM dorm_booking.comfort_categories
                WHERE id=:id AND organization_id=:org AND is_active""",
                id=action['comfort_category_id'], org=org_id):
                fail('Категория комфортности комнаты больше не активна. Выполните сверку повторно.', 409)
            if block_id is not None:
                block_count = scalar(db, """SELECT count(*) FROM dorm_booking.rooms
                    WHERE block_id=:block""", block=block_id)
                if int(block_count or 0) >= 4:
                    fail(f'В блоке уже четыре комнаты; комнату {action["room_number"]} добавить нельзя.', 409)
            room_id = scalar(db, """INSERT INTO dorm_booking.rooms
                (organization_id,building_id,floor_id,block_id,comfort_category_id,
                 room_number,capacity,gender_policy,status)
                VALUES (:org,:building,:floor,:block,:category,:number,:capacity,'ANY','ACTIVE')
                RETURNING id""", org=org_id, building=action['building_id'], floor=floor_id,
                block=block_id, category=action['comfort_category_id'],
                number=action['room_number'], capacity=action['capacity'])
            created_rooms[action['id']] = int(room_id)
            counts['rooms'] += 1

        for action in selected:
            if action['type'] != 'ADD_BED':
                continue
            room_id = (created_rooms[action['room_action_id']]
                       if action.get('room_action_id') else int(action['room_id']))
            exists = row(db, """SELECT id FROM dorm_booking.beds
                WHERE organization_id=:org AND room_id=:room
                  AND lower(btrim(bed_number))=lower(:number) FOR UPDATE""",
                org=org_id, room=room_id, number=action['bed_number'])
            if exists:
                fail('Койко-место появилось в реестре после предпросмотра. Выполните сверку повторно.', 409)
            tariff_ids = [int(value) for value in action.get('tariff_ids', [])]
            if tariff_ids:
                room_data = row(db, """SELECT building_id,comfort_category_id,capacity
                    FROM dorm_booking.rooms WHERE id=:id AND organization_id=:org""",
                    id=room_id, org=org_id)
                validate_assigned_tariffs(db, org_id, room_data['building_id'],
                    room_data['comfort_category_id'], room_data['capacity'], tariff_ids)
            bed_id = scalar(db, """INSERT INTO dorm_booking.beds
                (organization_id,room_id,bed_number,gender_policy,tariff_id,status)
                VALUES (:org,:room,:number,:gender,:tariff,'DRAFT') RETURNING id""",
                org=org_id, room=room_id, number=action['bed_number'],
                gender=action['gender_policy'], tariff=tariff_ids[0] if tariff_ids else None)
            for tariff_id in tariff_ids:
                db.execute(text("""INSERT INTO dorm_booking.bed_tariff_links
                    (organization_id,bed_id,tariff_id) VALUES (:org,:bed,:tariff)
                    ON CONFLICT (bed_id,tariff_id) DO NOTHING"""),
                    {'org': org_id, 'bed': bed_id, 'tariff': tariff_id})
            created_beds[action['id']] = int(bed_id)
            counts['beds'] += 1

        for action in selected:
            if action['type'] not in ('CHANGE_STATUS','SET_NEW_BED_STATUS'):
                continue
            if action['type'] == 'CHANGE_STATUS':
                bed_id = int(action['bed_id'])
                current_status = action['current_status']
                live_bed = _inventory_sync_live_bed(db, org_id, bed_id)
            else:
                bed_id = created_beds[action['bed_action_id']]
                current_status = 'DRAFT'
                live_bed = _inventory_sync_live_bed(db, org_id, bed_id)
            if not live_bed or live_bed['status'] != current_status:
                fail('Статус койко-места изменился во время применения. Выполните сверку повторно.', 409)
            if action['type'] == 'CHANGE_STATUS' and (
                int(live_bed['room_id']) != int(action['room_id']) or
                str(live_bed['bed_number']).strip().casefold() != str(action['bed_number']).strip().casefold() or
                int(live_bed['building_id']) != int(action['building_id']) or
                int(live_bed['floor_id']) != int(action['floor_id']) or
                (int(live_bed['block_id']) if live_bed.get('block_id') is not None else None) != action.get('block_id') or
                str(live_bed['room_number']).strip().casefold() != str(action['room_number']).strip().casefold()):
                fail('Расположение койко-места изменилось во время применения. Выполните сверку повторно.', 409)
            target_status = action['target_status']
            blocker = _inventory_sync_status_blocker(
                live_bed, target_status, organization_active, fee_policy_exists)
            if blocker:
                fail(f"Нельзя изменить статус места: {blocker}", 409)
            if target_status == 'ACTIVE':
                scalar(db, 'SELECT dorm_booking.set_bed_publication(:bid,:actor,true)',
                       bid=bed_id, actor=u['id'])
                counts['published'] += 1
            elif target_status == 'INACTIVE':
                if current_status == 'ACTIVE':
                    scalar(db, 'SELECT dorm_booking.set_bed_publication(:bid,:actor,false)',
                           bid=bed_id, actor=u['id'])
                else:
                    db.execute(text("""UPDATE dorm_booking.beds SET status='INACTIVE'
                        WHERE id=:id AND organization_id=:org"""), {'id': bed_id, 'org': org_id})
            elif target_status == 'DRAFT':
                if current_status == 'ACTIVE':
                    fail('Опубликованное место нельзя вернуть в черновик через Excel-сверку.', 409)
                db.execute(text("""UPDATE dorm_booking.beds SET status='DRAFT'
                    WHERE id=:id AND organization_id=:org"""), {'id': bed_id, 'org': org_id})
            else:
                fail('Недопустимый статус койко-места в выбранном действии.', 422)
            counts['status_changes'] += 1

        counts.update(one_c_sync.apply_actions(db, org_id, u['id'], body.batch_id,
            selected, created_beds, rows, row, scalar,
            lambda query, **params: db.execute(text(query), params), fail, validate_assigned_tariffs))

        db.execute(text("""UPDATE dorm_booking.inventory_sync_previews
            SET status='APPLIED',applied_at=now() WHERE id=:id AND organization_id=:org"""),
            {'id': body.batch_id, 'org': org_id})
        log(db, u, 'INVENTORY_RECONCILIATION_APPLIED', 'inventory_sync_previews', body.batch_id,
            'Подтверждена сверка реестра койко-мест с Excel', details={**counts,
            'selected_actions': len(selected), 'file_name': batch.get('source_filename')})
        db.commit()
        return {'ok': True, 'batch_id': body.batch_id, **counts,
                'selected_actions': len(selected)}
    except HTTPException:
        db.rollback()
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


def _verify_onec_internal_signature(request: Request, raw: bytes):
    if not ONEC_CONNECTOR_SECRET or len(ONEC_CONNECTOR_SECRET) < 32:
        fail('Внутренний коннектор 1С не настроен', 503)
    timestamp = request.headers.get('X-OneC-Timestamp', '')
    signature = request.headers.get('X-OneC-Signature', '')
    try:
        issued = int(timestamp)
    except (TypeError, ValueError):
        fail('Недействительная подпись коннектора 1С', 401)
    if abs(time.time() - issued) > 60:
        fail('Срок подписи коннектора 1С истёк', 401)
    digest = hashlib.sha256(raw).hexdigest()
    canonical = f'{timestamp}\n{request.method.upper()}\n{request.url.path}\n{digest}'
    expected = hmac.new(ONEC_CONNECTOR_SECRET.encode('utf-8'), canonical.encode('utf-8'), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        fail('Недействительная подпись коннектора 1С', 401)
    request.state.audit_auth_context = 'signed_onec_connector'


def _onec_connector_org_id():
    if ONEC_CONNECTOR_ORGANIZATION_ID <= 0:
        fail('Укажите ONEC_CONNECTOR_ORGANIZATION_ID в конфигурации основного API', 503)
    return ONEC_CONNECTOR_ORGANIZATION_ID


def _onec_connector_actor(db: Session, organization_id: int):
    actor_id = ONEC_CONNECTOR_ACTOR_USER_ID
    if actor_id:
        actor = row(db, """SELECT * FROM dorm_booking.users WHERE id=:id
            AND organization_id=:org AND role='ORG_ADMIN' AND status='ACTIVE'
            AND deleted_at IS NULL""", id=actor_id, org=organization_id)
    else:
        actor = row(db, """SELECT * FROM dorm_booking.users WHERE organization_id=:org
            AND role='ORG_ADMIN' AND status='ACTIVE' AND deleted_at IS NULL
            ORDER BY id LIMIT 1""", org=organization_id)
    if not actor:
        fail('Для коннектора 1С не найден активный администратор организации', 503)
    return actor


@app.get('/api/internal/onec/registry')
async def internal_onec_registry(request: Request, db: Session = Depends(db_session)):
    raw = await request.body()
    _verify_onec_internal_signature(request, raw)
    org_id = _onec_connector_org_id()
    organization = row(db, """SELECT id,name,short_name FROM dorm_booking.organizations
        WHERE id=:id AND status='ACTIVE' AND platform_blocked_at IS NULL""", id=org_id)
    if not organization:
        fail('Организация коннектора не найдена или отключена', 404)
    # The signed snapshot is limited to the configured owner's physical inventory.
    # No resident information or password hashes are sent through this endpoint.
    query = admin_occupancy_sql(INVENTORY_PHYSICAL_SQL).replace(
        '    UNION ALL SELECT bed_id FROM dorm_booking.university_bed_transfers WHERE recipient_id=:o',''
    ).replace('dorm_booking.effective_bed_gender_policy(b.id)', 'b.gender_policy')
    items = rows(db, query, o=org_id)
    # The optional documents table is checked once, not once for every bed.
    document_blocker = ("WHEN scoped.building_bed_count=1 AND EXISTS(SELECT 1 FROM dorm_booking.documents d WHERE d.building_id=scoped.building_id AND d.organization_id=:org) THEN 'К общежитию привязаны документы.'" 
        if scalar(db,"SELECT to_regclass('dorm_booking.documents') IS NOT NULL") else "")
    metadata = {r['id']: r for r in rows(db, """WITH bed_scope AS (
        SELECT b.id,b.room_id,r.building_id,b.onec_change_rule,b.onec_valid_from,b.onec_valid_to,
          count(*) OVER(PARTITION BY b.room_id) AS room_bed_count,
          count(*) OVER(PARTITION BY r.building_id) AS building_bed_count
        FROM dorm_booking.beds b JOIN dorm_booking.rooms r ON r.id=b.room_id AND r.organization_id=b.organization_id
        WHERE b.organization_id=:org
      ), period_history AS (
        SELECT bp.bed_id, TRUE AS has_history,
          bool_or(bp.check_out_date>(now() AT TIME ZONE 'Europe/Moscow')::date
            AND (bp.status='ACTIVE' OR COALESCE(bk.status IN ('PENDING_ADMIN','CONFIRMED'),FALSE))) AS transfer_period_busy
        FROM dorm_booking.bed_periods bp
        LEFT JOIN dorm_booking.bookings bk ON bk.bed_period_id=bp.id AND bk.organization_id=bp.organization_id
        WHERE bp.organization_id=:org GROUP BY bp.bed_id
      )
      SELECT scoped.id,scoped.onec_change_rule,scoped.onec_valid_from,scoped.onec_valid_to,
        COALESCE(h.has_history,FALSE) AS has_history,
        COALESCE(h.transfer_period_busy,FALSE) AS transfer_period_busy,
        CASE
          WHEN scoped.building_bed_count=1 AND EXISTS(SELECT 1 FROM dorm_booking.booking_bundles g
            JOIN dorm_booking.rooms r ON r.id=g.room_id WHERE r.building_id=scoped.building_id AND r.organization_id=:org)
            THEN 'Есть история групповых заявок общежития.'
          WHEN scoped.room_bed_count=1 AND EXISTS(SELECT 1 FROM dorm_booking.booking_bundles g WHERE g.room_id=scoped.room_id)
            THEN 'Есть история групповых заявок комнаты.'
          WHEN scoped.building_bed_count=1 AND EXISTS(SELECT 1 FROM dorm_booking.quota_pools q WHERE q.building_id=scoped.building_id AND q.organization_id=:org)
            THEN 'В общежитии есть количественные пулы.'
          WHEN scoped.building_bed_count=1 AND EXISTS(SELECT 1 FROM dorm_booking.bookings bk
            JOIN dorm_booking.tariffs t ON t.id=bk.tariff_id WHERE t.building_id=scoped.building_id AND t.organization_id=:org)
            THEN 'Тарифы общежития связаны с историей бронирований.'
          """ + document_blocker + """
          ELSE '' END AS delete_structure_reason
      FROM bed_scope scoped LEFT JOIN period_history h ON h.bed_id=scoped.id""", org=org_id)}
    return {
        'organization': organization,
        'beds': [{
            'id': item['id'], 'building_id': item['building_id'],
            'building_name': item['building_name'], 'floor_number': item['floor_number'],
            'block_name': item.get('block_name'), 'room_id': item['room_id'],
            'room_number': item['room_number'], 'bed_number': item['bed_number'],
            'publication_status': item['status'], 'occupancy_status': item['occupancy_status'],
            'pool_id': item.get('pool_id'), 'category_name': item.get('category_name'), 'category_id': item.get('comfort_category_id'),
            'gender_policy': item.get('gender_policy'), 'gender_policy_declared': item.get('gender_policy_declared'),
            'tariff_amount': item.get('tariff_amount'), 'tariff_links': item.get('tariff_links') or [],
            'tariff_id': item.get('tariff_id'), 'capacity': item.get('capacity'),
            'transfer_recipient_id': item.get('transfer_recipient_id'), 'transfer_recipient_name': item.get('transfer_recipient_name'),
            'future_occupied': bool(item.get('future_occupied')),
            'has_history': bool(metadata.get(item['id'],{}).get('has_history')),
            'delete_structure_reason': metadata.get(item['id'],{}).get('delete_structure_reason') or '',
            'transfer_period_busy': bool(metadata.get(item['id'],{}).get('transfer_period_busy')),
            'structure_active': (item.get('building_status')=='ACTIVE' and item.get('floor_status')=='ACTIVE'
                and item.get('room_status')=='ACTIVE' and item.get('block_status') in (None,'ACTIVE')),
            'structure_archived': any(item.get(k)=='ARCHIVED' for k in ('building_status','floor_status','block_status','room_status')),
            'onec_change_rule': metadata.get(item['id'],{}).get('onec_change_rule'),
            'onec_valid_from': metadata.get(item['id'],{}).get('onec_valid_from'),
            'onec_valid_to': metadata.get(item['id'],{}).get('onec_valid_to'),
        } for item in items],
        'count': len(items),
        'checked_at': datetime.now(ZoneInfo('Europe/Moscow')).isoformat(),
    }


@app.post('/api/internal/onec/system-events/pull')
async def internal_onec_pull(request: Request, db: Session = Depends(db_session)):
    raw = await request.body()
    _verify_onec_internal_signature(request, raw)
    org_id = _onec_connector_org_id()
    try:
        payload = json.loads(raw)
        cursor = payload.get('after', 0)
        if type(cursor) is not int or not 0 <= cursor <= 9223372036854775807:
            raise ValueError()
    except (ValueError, TypeError, AttributeError):
        fail('Некорректный курсор событий 1С', 422)
    if not scalar(db, "SELECT EXISTS(SELECT 1 FROM dorm_booking.organizations WHERE id=:org AND status='ACTIVE' AND platform_blocked_at IS NULL)", org=org_id):
        fail('Организация коннектора не найдена или отключена', 404)
    if not scalar(db, "SELECT to_regclass('dorm_booking.onec_system_events') IS NOT NULL"):
        fail('Выполните миграцию журнала событий 1С', 503)
    items = rows(db, """SELECT id,payload,created_at FROM dorm_booking.onec_system_events
        WHERE organization_id=:org AND id>:cursor ORDER BY id LIMIT 201""", org=org_id, cursor=cursor)
    events = [{'cursor': int(item['id']), 'event': item['payload'],
               'created_at': item['created_at']} for item in items[:200]]
    return {'organization_id': org_id, 'events': events,
            'next_cursor': events[-1]['cursor'] if events else cursor,
            'has_more': len(items)>200,
            'registry_revision': onec_registry_revision(db, org_id)}


def onec_registry_revision(db, org_id):
    return row(db, """SELECT COALESCE(r.inventory_revision,0) AS inventory_revision,
        COALESCE(r.users_revision,0) AS users_revision,
        (SELECT max(b.planned_arrival_at) FROM dorm_booking.bookings b
         WHERE b.organization_id=:org AND b.status='CONFIRMED' AND b.planned_arrival_at<=now()) AS arrival_revision
        FROM (SELECT CAST(:org AS bigint) AS organization_id) scope
        LEFT JOIN dorm_booking.onec_registry_revisions r USING(organization_id)""", org=org_id) or {'inventory_revision':0,'users_revision':0,'arrival_revision':None}


@app.get('/api/admin/onec/registry-details')
def admin_onec_registry_details(db: Session=Depends(db_session), u: dict=Depends(current_user)):
    # Personal details require a real organization administrator session, never merely a connector signature.
    oid=org_admin(u)
    return rows(db, """SELECT bp.id AS period_id,bp.bed_id,bp.period_type,bp.check_in_date AS check_in,
      bp.check_out_date AS check_out,bk.id AS booking_id,bk.application_number,bk.status AS booking_status,
      bk.actual_check_in_at,bk.planned_arrival_at,to_char(bk.planned_arrival_at AT TIME ZONE o.timezone,'HH24:MI') AS planned_arrival_time,
      (bk.management_organization_id=:org) AS booking_manage_allowed,
      (bk.status='CONFIRMED' AND bk.actual_check_in_at IS NULL AND bp.check_in_date<=(now() AT TIME ZONE o.timezone)::date AND bp.check_out_date>(now() AT TIME ZONE o.timezone)::date AND bk.management_organization_id=:org) AS arrival_allowed,
      (bk.status='CONFIRMED' AND bk.actual_check_in_at IS NULL AND COALESCE(bk.planned_arrival_at<=now(),bp.check_in_date<=(now() AT TIME ZONE o.timezone)::date) AND bk.management_organization_id=:org) AS no_show_allowed,
      bk.booking_amount,bk.booking_offset_percent,bk.booking_offset_amount,
      COALESCE(bk.tariff_amount_snapshot,bp.onec_tariff_amount_snapshot) AS tariff_amount_snapshot,
      COALESCE(bk.tariff_unit_snapshot,bp.onec_tariff_unit_snapshot) AS tariff_unit_snapshot,
      bundle.kind AS bundle_kind,bundle.status AS bundle_status,
      CASE WHEN person.organization_id=:org THEN person.login END AS person_login,
      CASE WHEN person.organization_id=:org THEN concat_ws(' ',person.last_name,person.first_name,person.middle_name) END AS tenant_name,
      CASE WHEN person.organization_id=:org THEN person.role END AS tenant_role,
      CASE WHEN person.organization_id=:org THEN person.education_level END AS education_level,
      CASE WHEN person.organization_id=:org THEN person.study_start_date END AS study_start_date,
      CASE WHEN person.organization_id=:org THEN person.faculty END AS faculty,
      CASE WHEN person.organization_id=:org THEN person.course_number END AS course_number,
      CASE WHEN person.organization_id=:org THEN person.citizenship_category END AS citizenship_category,
      COALESCE(bp.onec_contract,CASE WHEN bp.note LIKE '1С, сверка %; %' THEN split_part(bp.note,'; ',2) END) AS contract
      FROM dorm_booking.bed_periods bp
      JOIN dorm_booking.organizations o ON o.id=bp.organization_id
      LEFT JOIN dorm_booking.bookings bk ON bk.bed_period_id=bp.id AND bk.organization_id=bp.organization_id
      LEFT JOIN dorm_booking.users person ON person.id=COALESCE(bp.existing_user_id,bk.person_user_id)
      LEFT JOIN dorm_booking.booking_bundles bundle ON bundle.id=bk.bundle_id
      WHERE bp.organization_id=:org AND bp.status='ACTIVE'
        AND bp.check_out_date>(now() AT TIME ZONE 'Europe/Moscow')::date
      ORDER BY bp.bed_id,bp.check_in_date,bp.id""",org=oid)


class OneCMetadataIn(BaseModel):
    change_rule: Optional[str] = Field(default=None,max_length=255)
    valid_from: Optional[date] = None
    valid_to: Optional[date] = None
    period_id: Optional[int] = Field(default=None,gt=0)
    contract: Optional[str] = Field(default=None,max_length=255)


@app.put('/api/admin/onec/beds/{bed_id}/metadata')
def admin_onec_metadata(bed_id:int, body:OneCMetadataIn, db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    if body.valid_from and body.valid_to and body.valid_to<body.valid_from:
        fail('Окончание действия не может быть раньше начала',422)
    if not row(db,"SELECT id FROM dorm_booking.beds WHERE id=:bed AND organization_id=:org FOR UPDATE",bed=bed_id,org=oid):
        fail('Койко-место не найдено',404)
    if body.period_id is not None:
        if not row(db,"SELECT id FROM dorm_booking.bed_periods WHERE id=:period AND bed_id=:bed AND organization_id=:org AND status='ACTIVE' FOR UPDATE",period=body.period_id,bed=bed_id,org=oid):
            fail('Период проживания изменился. Обновите реестр.',409)
        db.execute(text("UPDATE dorm_booking.bed_periods SET onec_contract=:contract WHERE id=:period AND organization_id=:org"),{'contract':body.contract or '', 'period':body.period_id,'org':oid})
    elif body.contract:
        fail('Договор должен быть связан с действующим периодом',422)
    db.execute(text("UPDATE dorm_booking.beds SET onec_change_rule=:rule,onec_valid_from=:start,onec_valid_to=:finish WHERE id=:bed AND organization_id=:org"),
        {'rule':body.change_rule,'start':body.valid_from,'finish':body.valid_to,'bed':bed_id,'org':oid})
    log(db,u,'ONEC_METADATA_UPDATED','beds',bed_id)
    db.commit()
    return {'ok':True}


@app.post('/api/internal/onec/events/preview')
async def internal_onec_events_preview(request: Request, db: Session = Depends(db_session)):
    raw = await request.body()
    _verify_onec_internal_signature(request, raw)
    try:
        payload = json.loads(raw or b'{}')
        events = payload.get('events') or []
        if not isinstance(events, list) or not events or len(events) > 500:
            fail('Передайте от 1 до 500 API-событий 1С', 422)
    except (ValueError, TypeError, json.JSONDecodeError):
        fail('Некорректный список API-событий 1С', 422)

    org_id = _onec_connector_org_id()
    if not scalar(db, "SELECT to_regclass('dorm_booking.inventory_sync_previews') IS NOT NULL AND to_regprocedure('dorm_booking.sync_1c_period(bigint,bigint,bigint,date,date)') IS NOT NULL"):
        fail('Выполните миграцию v7.7 для сверки 1С.', 503)
    actor = _onec_connector_actor(db, org_id)
    request.state.audit_actor = {k: actor.get(k) for k in ('id','login','role','organization_id')}
    today = str(scalar(db, "SELECT (now() AT TIME ZONE 'Europe/Moscow')::date"))
    actions = []
    differences = []
    errors = []
    seen_beds = set()
    for index, event in enumerate(events, 1):
        event_id = str(event.get('event_id') or f'event-{index}')[:120]
        method = str(event.get('method') or '').upper()
        path = str(event.get('path') or '')
        if method not in ('POST', 'PUT', 'PATCH', 'DELETE') or not re.fullmatch(r'/api/beds/\d+/occupancy', path):
            errors.append({'row': event_id, 'error': 'Принимаются только API-запросы изменения занятости /api/beds/{id}/occupancy'}); continue
        try:
            bed_id = int(event.get('bed_id'))
        except (TypeError, ValueError):
            errors.append({'row': event_id, 'error': 'bed_id: укажите числовой ID койко-места'}); continue
        path_bed = int(path.split('/')[3])
        if path_bed != bed_id:
            errors.append({'row': event_id, 'error': 'bed_id не совпадает с ID в API-пути'}); continue
        try:
            source_status = int(event.get('status_code') or 0)
        except (TypeError, ValueError):
            source_status = 0
        if source_status < 200 or source_status >= 300:
            errors.append({'row': event_id, 'error': 'Исходный API-запрос завершился ошибкой и не будет применён'}); continue
        status = str(event.get('occupancy_status') or '').strip().upper()
        if status not in ('FREE', 'OCCUPIED'):
            errors.append({'row': event_id, 'error': 'occupancy_status: допустимы только FREE или OCCUPIED'}); continue
        if bed_id in seen_beds:
            errors.append({'row': event_id, 'error': 'Для одного койко-места получено несколько событий. Оставьте последнее состояние.'}); continue
        seen_beds.add(bed_id)
        bed = row(db, """SELECT b.id,b.status,b.bed_number,r.room_number,f.floor_number,
            bl.name AS block_name,bu.name AS building_name,
            EXISTS(SELECT 1 FROM dorm_booking.quota_pool_beds pb
                JOIN dorm_booking.quota_pools qp ON qp.id=pb.pool_id
                WHERE pb.bed_id=b.id AND qp.status='ACTIVE') AS active_pool
            FROM dorm_booking.beds b
            JOIN dorm_booking.rooms r ON r.id=b.room_id AND r.organization_id=b.organization_id
            JOIN dorm_booking.floors f ON f.id=r.floor_id AND f.organization_id=r.organization_id
            JOIN dorm_booking.buildings bu ON bu.id=r.building_id AND bu.organization_id=r.organization_id
            LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id AND bl.organization_id=r.organization_id
            WHERE b.id=:bed AND b.organization_id=:org""", bed=bed_id, org=org_id)
        if not bed or bed['status'] == 'ARCHIVED':
            errors.append({'row': event_id, 'error': 'Койко-место не найдено в организации или архивировано'}); continue
        expected_status = event.get('expected_occupancy_status')
        if expected_status is not None:
            registry_bed = _onec_bed_registry_row(db, org_id, bed_id)
            if (expected_status not in ('FREE','OCCUPIED') or not registry_bed
                    or registry_bed.get('occupancy_status') != expected_status
                    or registry_bed.get('pool_id') is not None):
                errors.append({'row': event_id, 'error': 'Занятость изменилась или место находится в пуле. Обновите реестр.'}); continue
        current = one_c_sync.periods(rows, db, org_id, bed_id)
        target = None
        if status == 'OCCUPIED':
            login = str(event.get('user_login') or '').strip()
            if not login:
                errors.append({'row': event_id, 'error': 'user_login: для статуса OCCUPIED укажите логин проживающего'}); continue
            try:
                start = date.fromisoformat(str(event.get('check_in_date') or '')[:10])
                finish = date.fromisoformat(str(event.get('check_out_date') or '')[:10])
                if finish <= start or finish <= date.fromisoformat(today):
                    raise ValueError()
            except (TypeError, ValueError):
                errors.append({'row': event_id, 'error': 'check_in_date / check_out_date: укажите корректный период, дата выезда должна быть позже сегодняшней даты'}); continue
            resident = row(db, """SELECT id,login,role FROM dorm_booking.users
                WHERE organization_id=:org AND lower(login)=lower(:login)
                  AND role IN ('STUDENT','GUEST') AND status='ACTIVE' AND deleted_at IS NULL
                ORDER BY CASE WHEN role='STUDENT' AND selected_student_card THEN 0 ELSE 1 END,id LIMIT 1""",
                org=org_id, login=login)
            if not resident:
                errors.append({'row': event_id, 'error': 'user_login: активный студент или гость с таким логином не найден'}); continue
            target = {'user_id': int(resident['id']), 'login': resident['login'], 'role': resident['role'],
                      'start': start.isoformat(), 'end': finish.isoformat(),
                      'contract': str(event.get('contract') or '')[:255]}
        active = [p for p in current if p['period_type'] != 'MAINTENANCE' and
            (p['check_in_date'] <= today if target is None else
             (p['check_in_date'] <= today or (p['check_in_date'] < target['end'] and p['check_out_date'] > target['start'])))]
        maintenance = [p for p in current if p['period_type'] == 'MAINTENANCE' and
            (p['check_in_date'] <= today if target is None else
             (p['check_in_date'] < target['end'] and p['check_out_date'] > target['start']))]
        if maintenance:
            errors.append({'row': event_id, 'error': 'Период пересекается с ремонтом. Изменение занятости не подготовлено.'}); continue
        if expected_status == 'FREE' and active:
            errors.append({'row': event_id, 'error': 'На месте появился период проживания или бронирования. Обновите реестр.'}); continue
        if target and any(p.get('booking_id') for p in active):
            errors.append({'row': event_id, 'error': 'На койко-месте есть активная заявка или бронирование. Коннектор не отменяет бронирования автоматически.'}); continue

        def same_resident(period):
            if not target:
                return False
            if target['role'] == 'STUDENT':
                return (period.get('occupant_role') == 'STUDENT' and
                        str(period.get('occupant_login') or '').casefold() == str(target['login']).casefold())
            return (period.get('existing_user_id') or period.get('person_user_id')) == target['user_id']

        same = [p for p in active if same_resident(p)]
        unchanged = bool(target and len(active) == 1 and len(same) == 1 and
            same[0]['check_in_date'] == target['start'] and same[0]['check_out_date'] == target['end'] and
            same[0].get('booking_status') != 'PENDING_ADMIN')
        if unchanged or (not target and not active):
            continue
        if target and bed['active_pool'] and not same:
            errors.append({'row': event_id, 'error': 'Койко-место входит в активный количественный пул. Сначала урегулируйте назначение.'}); continue
        if target:
            remove = [p['id'] for p in active if not same or p['id'] != same[0]['id']]
        else:
            remove = [p['id'] for p in active if p['period_type'] == 'EXISTING_OCCUPANCY' and not p.get('booking_id')]
            if any(p.get('booking_id') for p in active):
                errors.append({'row': event_id, 'error': 'На койко-месте есть активная заявка. Освобождение не может отменить бронирование.'}); continue
        old = '; '.join(f"Занято · {p['check_in_date']} — {p['check_out_date']}" for p in active) or 'Свободно'
        new_value = f"Занято · {target['start']} — {target['end']}" if target else 'Свободно'
        action_id = f'api:{event_id}'
        label = f"{bed['building_name']} · этаж {bed['floor_number']} · комната {bed['room_number']} · место {bed['bed_number']}"
        action = {'id': action_id, 'type': 'ONE_C_OCCUPANCY', 'bed_id': bed_id, 'expected': current,
                  'remove': remove, 'keep': same[0]['id'] if same else None, 'target': target,
                  'dependencies': [], 'row_numbers': [event_id], 'label': label,
                  'applicable': True, 'selected_by_default': True}
        if expected_status is not None:
            action['expected_occupancy_status'] = expected_status
        actions.append(action)
        differences.append({'id': f'diff:{index}', 'row': event_id, 'bed_id': bed_id, 'label': label,
            'field': 'Занятость / период проживания', 'current_value': old,
            'excel_value': new_value, 'new_occupancy_status': status, 'action_id': action_id})

    plan = {'source': '1C', 'source_kind': 'API', 'actions': actions, 'occupancy_differences': differences,
            'other_field_differences': [], 'row_errors': errors, 'total_row_errors': len(errors),
            'total_occupancy_differences': len(differences), 'total_other_field_differences': 0,
            'summary': {'total_differences': len(differences), 'not_in_file': 0}, 'warnings': [],
            'excel_rows': len(events)}
    if not actions:
        return {'ok': True, 'batch_id': None, 'file_name': 'API-запросы 1С', **plan}
    sha = hashlib.sha256(raw).hexdigest()
    batch_id = scalar(db, """INSERT INTO dorm_booking.inventory_sync_previews
        (organization_id,created_by_user_id,source_filename,source_sha256,preview,expires_at)
        VALUES (:org,:actor,'onec_api_events.json',:sha,CAST(:preview AS jsonb),now()+interval '30 minutes')
        RETURNING id""", org=org_id, actor=actor['id'], sha=sha,
        preview=json.dumps(plan, ensure_ascii=False, default=str))
    db.commit()
    return {'ok': True, 'batch_id': int(batch_id), 'file_name': 'API-запросы 1С',
            'expires_in_minutes': 30, **plan}


@app.post('/api/internal/onec/reconcile/apply')
async def internal_onec_reconcile_apply(request: Request, db: Session = Depends(db_session)):
    raw = await request.body()
    _verify_onec_internal_signature(request, raw)
    try:
        payload = json.loads(raw or b'{}')
        body = InventoryReconciliationApplyIn.model_validate(payload)
    except Exception:
        fail('Некорректный запрос применения сверки 1С', 422)
    org_id = _onec_connector_org_id()
    batch = row(db, """SELECT preview FROM dorm_booking.inventory_sync_previews
        WHERE id=:id AND organization_id=:org AND status='PENDING' AND expires_at>now()""",
        id=body.batch_id, org=org_id)
    if not batch:
        fail('Предпросмотр сверки не найден или истёк. Выполните проверку повторно.', 409)
    plan = batch.get('preview') or {}
    if isinstance(plan, str):
        try:
            plan = json.loads(plan)
        except ValueError:
            plan = {}
    allowed_ids = {str(action.get('id')) for action in (plan.get('actions') or [])
                   if action.get('type') == 'ONE_C_OCCUPANCY' and action.get('applicable') is not False}
    if any(str(action_id) not in allowed_ids for action_id in body.selected_action_ids):
        fail('Коннектор 1С может применять только изменения занятости койко-мест', 403)
    actor = _onec_connector_actor(db, org_id)
    request.state.audit_actor = {k: actor.get(k) for k in ('id','login','role','organization_id')}
    return apply_inventory_reconciliation(body, db, actor)



class AssignIn(BaseModel):
    bed_id:int


@app.post('/api/admin/bookings/{bid}/assign')
def admin_assign(bid:int,body:AssignIn,background_tasks:BackgroundTasks,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    bk=row(db,'''SELECT bk.id,bk.organization_id,bk.status,bk.bed_period_id,sl.pool_id,
        qp.status AS period_status,qp.check_in_date,qp.check_out_date,uu.gender AS person_gender
        FROM dorm_booking.bookings bk
       JOIN dorm_booking.users uu ON uu.id=bk.person_user_id
       JOIN dorm_booking.quota_slot_periods qp ON qp.id=bk.quota_slot_period_id
       JOIN dorm_booking.quota_slots sl ON sl.id=qp.slot_id
       WHERE bk.id=:id AND bk.organization_id=:org AND bk.booking_mode='QUOTA' ''',id=bid,org=oid)
    if not bk or bk['organization_id']!=oid:
        fail('Заявка не найдена',404)
    mode = scalar(db,'SELECT inventory_mode FROM dorm_booking.quota_pools WHERE id=:pool',pool=bk['pool_id'])
    if mode != 'PHYSICAL':
        fail('В виртуальном количественном пуле назначение конкретной койки не требуется',409)
    if not row(db, 'SELECT bed_id FROM dorm_booking.quota_pool_beds WHERE pool_id=:pool AND bed_id=:bed AND organization_id=:org',
               pool=bk['pool_id'], bed=body.bed_id, org=oid):
        fail('Место не закреплено за этим количественным пулом',409)
    if bk['status'] not in ('PENDING_ADMIN','CONFIRMED'):
        fail('Назначение невозможно: заявку уже отменили, завершили или отметили неявку.',409)
    if bk['bed_period_id'] is not None:
        fail('Для этой заявки физическое койко-место уже назначено.',409)
    if bk['period_status']!='ACTIVE':
        fail('Резерв пула отменён или завершён. Назначение места невозможно.',409)
    candidate=row(db,'''SELECT b.status AS bed_status,b.organization_id,
            r.status AS room_status,f.status AS floor_status,
            bu.status AS building_status,bl.status AS block_status,
            dorm_booking.bed_allowed_for_gender(b.id,:gender) AS gender_compatible,
            EXISTS (SELECT 1 FROM dorm_booking.bed_periods bp WHERE bp.bed_id=b.id
               AND bp.status='ACTIVE' AND daterange(bp.check_in_date,bp.check_out_date,'[)')
                && daterange(CAST(:start AS date),CAST(:finish AS date),'[)'))
            OR EXISTS (SELECT 1 FROM dorm_booking.gpb_active_inventory_bed_holds h WHERE h.bed_id=b.id
                AND daterange(h.check_in,h.check_out,'[)') && daterange(CAST(:start AS date),CAST(:finish AS date),'[)')) AS occupied
        FROM dorm_booking.beds b JOIN dorm_booking.rooms r ON r.id=b.room_id
        JOIN dorm_booking.floors f ON f.id=r.floor_id
        JOIN dorm_booking.buildings bu ON bu.id=r.building_id
        LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id
        WHERE b.id=:bed AND b.organization_id=:org''',gender=bk['person_gender'],start=bk['check_in_date'],
        finish=bk['check_out_date'],bed=body.bed_id,org=oid)
    if not candidate:
        fail('Койка не найдена в базе данных.',404)
    if candidate['bed_status'] not in ('DRAFT','INACTIVE'):
        fail('Койка уже опубликована отдельно или архивирована и не может быть назначена из пула.',409)
    if candidate['room_status']!='ACTIVE' or candidate['floor_status']!='ACTIVE' or candidate['building_status']!='ACTIVE' or candidate['block_status'] not in ('ACTIVE',None):
        fail('Не удалось назначить койку: комната, этаж, блок или общежитие не активны.',409)
    if not candidate['gender_compatible']:
        fail('Нельзя назначить койку: она не подходит по ограничению пола проживающего.',409)
    if candidate['occupied']:
        fail('Койка занята на даты этой заявки. Выберите другое свободное место.',409)
    before_bed = _onec_bed_registry_row(db, oid, body.bed_id)
    previous_bed_status = before_bed.get('occupancy_status') if before_bed else 'POOL'
    try:
        pid=scalar(db,'SELECT dorm_booking.assign_quota_booking_bed(:bid,:bed,:actor)',bid=bid,bed=body.bed_id,actor=u['id'])
        log(db,u,'BED_ASSIGNED','bookings',bid,'Назначена кровать',{'bed_id':body.bed_id})
        after = _onec_bed_registry_row(db, oid, body.bed_id)
        event = {
            'event_id': str(uuid.uuid4()), 'organization_id': int(oid),
            'source_method': 'POST', 'source_path': f'/api/admin/bookings/{bid}/assign', 'source_status_code': 200,
            'event_type': 'BOOKING_BED_ASSIGNED', 'booking_id': int(bid), 'booking_mode': 'QUOTA',
            'bed_id': int(body.bed_id), 'pool_id': int(bk['pool_id']),
            'previous_occupancy_status': previous_bed_status or 'POOL',
            'occupancy_status': after.get('occupancy_status') if after else 'APPLICATION',
            'check_in_date': str(bk['check_in_date'])[:10], 'check_out_date': str(bk['check_out_date'])[:10],
            'summary': f'Администратор назначил место {body.bed_id} заявке №{bid}',
        }
        _store_onec_system_event(db, event)
        db.commit()
        _schedule_onec_system_event(background_tasks, event)
        return {'ok':True,'period_id':pid}
    except SQLAlchemyError as e:
        db.rollback()
        raise wrap_db_error(e)


@app.get('/api/admin/assignable-beds/{booking_id}')
def assignable_beds(booking_id:int,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    bk=row(db,"""SELECT bk.id,t.building_id,t.comfort_category_id,t.room_capacity,
        qp.check_in_date,qp.check_out_date,sl.pool_id FROM dorm_booking.bookings bk
        JOIN dorm_booking.tariffs t ON t.id=bk.tariff_id
        JOIN dorm_booking.quota_slot_periods qp ON qp.id=bk.quota_slot_period_id
        JOIN dorm_booking.quota_slots sl ON sl.id=qp.slot_id
        WHERE bk.id=:id AND bk.organization_id=:org AND bk.booking_mode='QUOTA'""",id=booking_id,org=oid)
    if not bk:
        fail('Заявка для распределения не найдена',404)
    if scalar(db,'SELECT inventory_mode FROM dorm_booking.quota_pools WHERE id=:pool',pool=bk['pool_id'])!='PHYSICAL':
        return []
    return rows(db,"""SELECT b.id,b.bed_number,r.room_number,f.floor_number,bl.name AS block_name
       FROM dorm_booking.beds b JOIN dorm_booking.rooms r ON r.id=b.room_id
       JOIN dorm_booking.floors f ON f.id=r.floor_id
       LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id
       JOIN dorm_booking.buildings bu ON bu.id=r.building_id
       JOIN dorm_booking.bookings bk ON bk.id=:booking
       JOIN dorm_booking.users person ON person.id=bk.person_user_id
       WHERE b.organization_id=:org AND b.status IN ('DRAFT','INACTIVE')
         AND r.status='ACTIVE' AND f.status='ACTIVE' AND bu.status='ACTIVE'
         AND (bl.id IS NULL OR bl.status='ACTIVE')
         AND dorm_booking.bed_allowed_for_gender(b.id,person.gender)
        AND EXISTS (SELECT 1 FROM dorm_booking.quota_pool_beds
                    WHERE pool_id=:pool AND bed_id=b.id)
        AND NOT EXISTS (SELECT 1 FROM dorm_booking.quota_pool_beds WHERE bed_id=b.id AND pool_id<>:pool)
        AND r.building_id=:building AND r.comfort_category_id=:cat AND r.capacity=:cap
        AND NOT EXISTS(SELECT 1 FROM dorm_booking.gpb_active_inventory_bed_holds h WHERE h.bed_id=b.id
           AND daterange(h.check_in,h.check_out,'[)') && daterange(:start,:finish,'[)'))
        AND NOT EXISTS(SELECT 1 FROM dorm_booking.bed_periods bp WHERE bp.bed_id=b.id AND bp.status='ACTIVE'
           AND daterange(bp.check_in_date,bp.check_out_date,'[)') && daterange(:start,:finish,'[)'))
       ORDER BY f.floor_number,r.room_number,b.bed_number""",
       booking=booking_id,org=oid,pool=bk['pool_id'],building=bk['building_id'],cat=bk['comfort_category_id'],cap=bk['room_capacity'],
       start=bk['check_in_date'],finish=bk['check_out_date'])


class AdminBookingAction(BaseModel):
    reason: Optional[str] = Field(default=None, max_length=1000)
    confirm_refund: bool = False


def _lock_residence_identity(db, person):
    # Same login lock as reserve and connector direct settlement; guest inserts
    # already lock the same user row in validate_and_price_booking.
    if person['role']=='STUDENT':
        db.execute(text('SELECT pg_advisory_xact_lock(hashtext(:org),hashtext(:login))'),
                   {'org':str(person['organization_id']),'login':person['login'].lower()})
    else:
        db.execute(text('SELECT id FROM dorm_booking.users WHERE id=:uid FOR UPDATE'),
                   {'uid':person['id']})


CURRENT_RESIDENT_IDENTITY_SQL = """p.organization_id=:org AND
    ((:student AND p.role='STUDENT' AND lower(p.login)=lower(:login))
      OR (NOT :student AND p.id=:uid))"""
CURRENT_RESIDENCE_SQL = """bp.status='ACTIVE'
    AND bp.check_in_date<=(now() AT TIME ZONE 'Europe/Moscow')::date
    AND bp.check_out_date>(now() AT TIME ZONE 'Europe/Moscow')::date
    AND (bp.period_type='EXISTING_OCCUPANCY'
         OR (bp.period_type='BOOKING' AND bk.status='CONFIRMED' AND bk.actual_check_in_at IS NOT NULL))"""


def _residence_identity_params(person):
    return {'org':person['organization_id'],'student':person['role']=='STUDENT',
            'login':person['login'],'uid':person['id']}


def _complete_previous_residences(db, actor, person, exclude_booking_ids=()):
    # This function is called only inside the successful new-arrival transaction.
    # A direct settlement and every occupied row of an earlier hostel booking
    # are closed by identity, not by room, application or student ticket.
    previous=rows(db,f"""SELECT bp.id AS period_id,bp.bed_id,bp.organization_id,
            bk.id AS booking_id,bk.quota_slot_period_id
        FROM dorm_booking.bed_periods bp
        LEFT JOIN dorm_booking.bookings bk ON bk.bed_period_id=bp.id
        JOIN dorm_booking.users p ON p.id=COALESCE(bp.existing_user_id,bk.person_user_id)
        WHERE {CURRENT_RESIDENT_IDENTITY_SQL} AND {CURRENT_RESIDENCE_SQL}
          AND (bk.id IS NULL OR NOT bk.id=ANY(CAST(:exclude AS bigint[])))
        ORDER BY bp.id FOR UPDATE OF bp""",
        **_residence_identity_params(person),exclude=list(exclude_booking_ids))
    for old in previous:
        db.execute(text("UPDATE dorm_booking.bed_periods SET onec_evicted_at=now() WHERE id=:id AND status='ACTIVE'"),
                   {'id':old['period_id']})
        if old['booking_id']:
            if old['quota_slot_period_id']:
                db.execute(text("UPDATE dorm_booking.quota_slot_periods SET onec_evicted_at=now() WHERE id=:id AND status='ACTIVE'"),
                           {'id':old['quota_slot_period_id']})
            if not scalar(db,"UPDATE dorm_booking.bookings SET status='COMPLETED' WHERE id=:id AND status='CONFIRMED' AND actual_check_in_at IS NOT NULL RETURNING id",id=old['booking_id']):
                fail('Прежнее размещение изменилось. Обновите реестр и повторите заселение.',409)
            if old['quota_slot_period_id']:
                db.execute(text("UPDATE dorm_booking.quota_slot_periods SET status='COMPLETED' WHERE id=:id AND status='ACTIVE'"),
                           {'id':old['quota_slot_period_id']})
        db.execute(text("UPDATE dorm_booking.bed_periods SET status='COMPLETED' WHERE id=:id AND status='ACTIVE'"),
                   {'id':old['period_id']})
        log(db,actor if actor.get('organization_id')==old['organization_id'] else None,'ONEC_RELOCATION_RELEASED','beds',old['bed_id'],
            details={'period_id':old['period_id'],'booking_id':old['booking_id']},org_id=old['organization_id'])
    return len(previous)


@app.get('/api/account/current-accommodations')
def current_accommodations(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'STUDENT','GUEST')
    return rows(db,f"""SELECT bp.id AS period_id,bk.id AS booking_id,bk.bundle_id,
        bu.id AS building_id,bu.name AS building_name,c.name AS category_name,
        r.room_number,b.bed_number,
        CASE WHEN bk.id IS NOT NULL THEN (bk.actual_check_in_at AT TIME ZONE org.timezone)::date
             ELSE bp.check_in_date END AS check_in,
        bp.check_out_date AS check_out,
        CASE WHEN bk.id IS NOT NULL THEN bk.tariff_amount_snapshot
             ELSE COALESCE(bp.onec_tariff_amount_snapshot,t.amount) END AS tariff_amount,
        CASE WHEN bk.id IS NOT NULL THEN bk.tariff_unit_snapshot
             ELSE COALESCE(bp.onec_tariff_unit_snapshot,t.billing_unit) END AS tariff_unit
        FROM dorm_booking.bed_periods bp
        LEFT JOIN dorm_booking.bookings bk ON bk.bed_period_id=bp.id
        JOIN dorm_booking.users p ON p.id=COALESCE(bp.existing_user_id,bk.person_user_id)
        JOIN dorm_booking.beds b ON b.id=bp.bed_id
        JOIN dorm_booking.rooms r ON r.id=b.room_id
        JOIN dorm_booking.buildings bu ON bu.id=r.building_id
        JOIN dorm_booking.organizations org ON org.id=bp.organization_id
        LEFT JOIN dorm_booking.comfort_categories c ON c.id=r.comfort_category_id
        LEFT JOIN dorm_booking.tariffs t ON bk.id IS NULL
          AND bp.onec_tariff_amount_snapshot IS NULL
          AND t.id=dorm_booking.assigned_tariff_id('EXACT_BED',b.id,b.organization_id,
          r.building_id,r.comfort_category_id,CAST(r.capacity AS smallint),
          CAST(CASE WHEN p.role='GUEST' THEN 'GUEST' ELSE p.education_basis END AS varchar),
          p.citizenship_category,bp.check_in_date)
        WHERE {CURRENT_RESIDENT_IDENTITY_SQL} AND {CURRENT_RESIDENCE_SQL}
        ORDER BY bu.id,r.room_number,b.bed_number,bp.id""",**_residence_identity_params(u))


def gpb_claim_arrival_capture(db, bid, bundle_id, oid):
    payment=row(db,"""SELECT * FROM dorm_booking.gpb_payment_orders
        WHERE (booking_id=:bid OR bundle_id=CAST(:bundle AS bigint)) FOR UPDATE""",
        bid=bid,bundle=bundle_id)
    if not payment:return
    if payment['state']=='HELD':
        if not payment.get('bank_token'):fail('Не найдена подтверждённая операция банка. Требуется сверка.',409)
        if not GPB.enabled:fail('Платёжный сервис отключён. Завершение оплаты недоступно.',503)
        # Capture claim becomes durable with actual arrival; worker handles POST.
        gpb_update(db,payment,'CAPTURE_PENDING')
        gpb_audit(db,payment,'ARRIVAL_CAPTURE','SUCCESS','CAPTURE_QUEUED')
    elif payment['state'] not in ('CAPTURE_PENDING','CAPTURED'):
        fail('Нельзя подтвердить заселение: платёж не подтверждён или отменяется. Проверьте его состояние.',409)


def admin_record_arrival(db, u, bid, background_tasks):
    oid=org_admin(u)
    head=row(db,"""SELECT bk.id,bk.bundle_id,g.kind,p.id AS person_id,p.organization_id AS home_org_id,p.login,p.role
        FROM dorm_booking.bookings bk
        JOIN dorm_booking.users p ON p.id=bk.person_user_id
        LEFT JOIN dorm_booking.booking_bundles g ON g.id=bk.bundle_id
        WHERE bk.id=:id AND bk.management_organization_id=:org""",id=bid,org=oid)
    if not head: fail('Заявка не найдена',404)
    try:
        person={'id':head['person_id'],'organization_id':head['home_org_id'],'login':head['login'],'role':head['role']}
        _lock_residence_identity(db,person)
        if head['bundle_id']:
            scalar(db,'SELECT id FROM dorm_booking.booking_bundles WHERE id=:id FOR UPDATE',id=head['bundle_id'])
        items=rows(db,"""SELECT bk.id,bk.organization_id,bk.booking_mode,bk.bundle_id,bk.status,
            bk.actual_check_in_at,bp.bed_id,qs.pool_id,bp.status AS period_status,bp.check_in_date,bp.check_out_date,
            (now() AT TIME ZONE o.timezone)::date AS today
            FROM dorm_booking.bookings bk JOIN dorm_booking.organizations o ON o.id=bk.organization_id
            LEFT JOIN dorm_booking.bed_periods bp ON bp.id=bk.bed_period_id
            LEFT JOIN dorm_booking.quota_slot_periods qp ON qp.id=bk.quota_slot_period_id
            LEFT JOIN dorm_booking.quota_slots qs ON qs.id=qp.slot_id
            WHERE bk.management_organization_id=:org AND
              (bk.id=:id OR (:whole AND bk.bundle_id=:bundle))
            ORDER BY bk.id FOR UPDATE OF bk""",org=oid,id=bid,whole=head['kind']=='HOSTEL_MULTI',bundle=head['bundle_id'])
        if not items or any(i['status']!='CONFIRMED' or i['actual_check_in_at'] is not None
                or not i['bed_id'] or i['period_status']!='ACTIVE'
                or not i['check_in_date']<=i['today']<i['check_out_date'] for i in items):
            fail('Заселение доступно только для действующей подтверждённой брони в пределах срока проживания',409)
        gpb_claim_arrival_capture(db,bid,head['bundle_id'],oid)
        before={i['id']:(_onec_bed_registry_row(db,i['organization_id'],i['bed_id']) or {}).get('occupancy_status') for i in items}
        relocated=_complete_previous_residences(db,u,person,[i['id'] for i in items])
        for i in items:
            db.execute(text("UPDATE dorm_booking.bookings SET actual_check_in_at=now(),actual_check_in_by=:actor WHERE id=:id"),{'actor':u['id'],'id':i['id']})
        events=[]
        for i in items:
            after=_onec_bed_registry_row(db,i['organization_id'],i['bed_id']) or {}
            event={'event_id':str(uuid.uuid4()),'organization_id':int(i['organization_id']),
                'source_method':'POST','source_path':f'/api/admin/bookings/{bid}/arrive','source_status_code':200,
                'event_type':'BOOKING_ARRIVED','booking_id':int(i['id']),'booking_mode':i['booking_mode'],
                'bundle_id':i['bundle_id'],'bed_id':int(i['bed_id']),'pool_id':i.get('pool_id'),
                'previous_occupancy_status':before[i['id']] or 'RESERVED','occupancy_status':after.get('occupancy_status') or 'OCCUPIED',
                'check_in_date':str(i['check_in_date']),'check_out_date':str(i['check_out_date']),
                'summary':f'Заселение: заявка №{i["id"]} · место {i["bed_id"]}'}
            _store_onec_system_event(db,event);events.append(event)
            log(db,u,'BOOKING_ARRIVED','bookings',i['id'])
        db.commit()
        for event in events: _schedule_onec_system_event(background_tasks,event)
        return {'ok':True,'relocated_count':relocated}
    except HTTPException:
        db.rollback();raise
    except SQLAlchemyError as exc:
        db.rollback();raise wrap_db_error(exc)


def gpb_admin_cancel_prepare(db, bid, bundle_id, oid, actor, confirmed):
    """Claim full reversal/refund under payment lock; caller commits with cancellation."""
    if bundle_id:
        scalar(db,'SELECT id FROM dorm_booking.booking_bundles WHERE id=:id FOR UPDATE',id=bundle_id)
    members=rows(db,"""SELECT id,status,actual_check_in_at,management_organization_id FROM dorm_booking.bookings
        WHERE (id=:bid OR bundle_id=CAST(:bundle AS bigint))
        ORDER BY id FOR UPDATE""",bid=bid,bundle=bundle_id)
    payment=row(db,"""SELECT * FROM dorm_booking.gpb_payment_orders
        WHERE (booking_id=:bid OR bundle_id=CAST(:bundle AS bigint)) FOR UPDATE""",
        bid=bid,bundle=bundle_id)
    if not payment:return None
    if any(m['management_organization_id']!=oid for m in members):fail('Не все места заявки находятся в вашем управлении.',403)
    if not members or any(m['actual_check_in_at'] is not None or m['status']=='COMPLETED' for m in members):
        fail('Нельзя отменить оплаченную заявку после фактического проживания.',409)
    if bundle_id and (any(m['status']=='NO_SHOW' for m in members) or not any(m['status'] in ('PENDING_ADMIN','CONFIRMED') for m in members)):
        fail('Для частично исполненной или закрытой общей заявки необходима отдельная сверка.',409)
    if not bundle_id and members[0]['status'] not in ('PENDING_ADMIN','CONFIRMED','NO_SHOW'):
        fail('Заявка уже закрыта.',409)
    if payment['state'] not in ('HELD','CAPTURE_PENDING','CAPTURED') or not payment['bank_token']:
        fail('Возврат уже обрабатывается либо платёж требует сверки.',409)
    if not confirmed:fail('Подтвердите возврат денежных средств по всей заявке.',409)
    if not GPB.enabled:fail('Платёжный сервис отключён. Возврат не начат.',503)
    # The existing SQL cancel guards accept RELEASE_PENDING. Explicit claim
    # precedes status update, within the same SQL transaction. No bank call here.
    gpb_update(db,payment,'RELEASE_PENDING')
    gpb_audit(db,payment,'ADMIN_REFUND','SUCCESS','REFUND_QUEUED',actor_id=actor['id'])
    return payment


@app.post('/api/admin/bookings/{bid}/{action}')
def admin_booking_action(bid: int, action: str,
                         body: AdminBookingAction,
                         background_tasks: BackgroundTasks,
                         db: Session = Depends(db_session),
                         u: dict = Depends(current_user)):
    oid=org_admin(u)
    bk=row(db,'SELECT id,organization_id,management_organization_id FROM dorm_booking.bookings WHERE id=:id',id=bid)
    if not bk or bk['management_organization_id']!=oid:
        fail('Заявка не найдена',404)
    if action=='arrive':
        return admin_record_arrival(db,u,bid,background_tasks)
    names={'confirm':'confirm_booking_admin','cancel':'cancel_booking_by_admin','no_show':'mark_booking_no_show'}
    if action not in names:
        fail('Неизвестное действие')
    reason = (body.reason or '').strip()
    if action == 'cancel' and not reason:
        fail('Укажите причину отмены', 422)
    bundle_id=scalar(db,'SELECT bundle_id FROM dorm_booking.bookings WHERE id=:id',id=bid)
    payment=None
    if action=='cancel':
        try:
            payment=gpb_admin_cancel_prepare(db,bid,bundle_id,oid,u,body.confirm_refund)
        except HTTPException:
            db.rollback();raise
        except SQLAlchemyError as e:
            db.rollback();raise wrap_db_error(e)
    if bundle_id:
        if action=='confirm':
            try:
                scalar(db,'SELECT id FROM dorm_booking.booking_bundles WHERE id=:id FOR UPDATE',id=bundle_id)
                before=bundle_event_snapshot(db,bundle_id)
                if not scalar(db,'SELECT dorm_booking.confirm_booking_bundle_admin(:id,:actor)',id=bundle_id,actor=u['id']):
                    fail('Заявка не ожидает подтверждения администратора или больше недоступна',409)
                log(db,u,'BOOKING_BUNDLE_ADMIN_CONFIRM','booking_bundles',bundle_id)
                events=bundle_events(db,bundle_id,before,f'/api/admin/bookings/{bid}/confirm')
                db.commit()
                for event in events: _schedule_onec_system_event(background_tasks,event)
                return {'ok':True,**({'refund_status':'RELEASE_PENDING'} if payment else {})}
            except HTTPException:
                db.rollback();raise
            except SQLAlchemyError as e:
                db.rollback();raise wrap_db_error(e)
        if action=='cancel':
            try:
                scalar(db,'SELECT id FROM dorm_booking.booking_bundles WHERE id=:id FOR UPDATE',id=bundle_id)
                before=bundle_event_snapshot(db,bundle_id)
                if not scalar(db,"SELECT dorm_booking.close_booking_bundle(:id,'CANCELLED',:reason,:actor)",id=bundle_id,reason=reason,actor=u['id']): fail('Заявка уже закрыта',409)
                log(db,u,'BOOKING_BUNDLE_ADMIN_CANCEL','booking_bundles',bundle_id,reason)
                events=bundle_events(db,bundle_id,before,f'/api/admin/bookings/{bid}/cancel',admin_cancel=True)
                db.commit()
                for event in events: _schedule_onec_system_event(background_tasks,event)
                return {'ok':True,**({'refund_status':'RELEASE_PENDING'} if payment else {})}
            except HTTPException:
                db.rollback();raise
            except SQLAlchemyError as e:
                db.rollback();raise wrap_db_error(e)
        # Lock parent before taking child locks; no-show follows the normal DB trigger.
        scalar(db,'SELECT id FROM dorm_booking.booking_bundles WHERE id=:id FOR UPDATE',id=bundle_id)
        bundle_before=bundle_event_snapshot(db,bundle_id)
    physical_org=bk['organization_id']
    booking_context = _onec_booking_context(db, bid, physical_org)
    if not booking_context:
        fail('Заявка не найдена',404)
    bed_id = int(booking_context['bed_id']) if booking_context.get('bed_id') else None
    pool_id = int(booking_context['pool_id']) if booking_context.get('pool_id') else None
    previous_bed_status = None
    if bed_id:
        before = _onec_bed_registry_row(db, physical_org, bed_id)
        previous_bed_status = before.get('occupancy_status') if before else None
    try:
        if action=='cancel' and payment:
            if not scalar(db,"""UPDATE dorm_booking.bookings SET status='CANCELLED',cancelled_at=clock_timestamp(),
                cancel_reason=:reason,cancelled_by_user_id=:actor
                WHERE id=:id AND management_organization_id=:org AND actual_check_in_at IS NULL
                AND status IN ('PENDING_ADMIN','CONFIRMED','NO_SHOW') RETURNING id""",
                id=bid,org=oid,reason=reason,actor=u['id']):
                fail('Заявка уже закрыта.',409)
        else:
            scalar(db, f'SELECT dorm_booking.{names[action]}(:id,:actor)', id=bid, actor=u['id'])
        if bundle_id and action=='no_show':
            log(db,u,'BOOKING_NO_SHOW','bookings',bid)
            events=bundle_events(db,bundle_id,bundle_before,f'/api/admin/bookings/{bid}/no_show')
            db.commit()
            for event in events: _schedule_onec_system_event(background_tasks,event)
            return {'ok':True,**({'refund_status':'RELEASE_PENDING'} if payment else {})}
        if action == 'cancel':
            # Existing DDL function sets CANCELLED and releases the reserved bed.
            # The author and reason distinguish an administrative cancellation.
            db.execute(text('''UPDATE dorm_booking.bookings
                SET cancel_reason=:reason, cancelled_by_user_id=:actor
                WHERE id=:id AND organization_id=:org AND status='CANCELLED' '''),
                {'reason': reason, 'actor': u['id'], 'id': bid, 'org': physical_org})
        log(db,u,'BOOKING_'+action.upper(),'bookings',bid,reason or action)
        after = _onec_bed_registry_row(db, physical_org, bed_id) if bed_id else None
        event_type = {'confirm':'BOOKING_CONFIRMED','cancel':'BOOKING_ADMIN_CANCELLED','no_show':'BOOKING_NO_SHOW'}[action]
        event = {
            'event_id': str(uuid.uuid4()), 'organization_id': int(physical_org),
            'source_method': 'POST', 'source_path': f'/api/admin/bookings/{bid}/{action}', 'source_status_code': 200,
            'event_type': event_type, 'booking_id': int(bid), 'booking_mode': booking_context['booking_mode'],
            'bed_id': bed_id, 'pool_id': pool_id,
            'previous_occupancy_status': previous_bed_status or ('SLOT_RESERVED' if pool_id else None),
            'occupancy_status': (after.get('occupancy_status') if after else ('SLOT_RESERVED' if pool_id and action == 'confirm' else 'SLOT_FREE' if pool_id else None)),
            'check_in_date': str(booking_context['check_in_date'])[:10] if booking_context.get('check_in_date') else None,
            'check_out_date': str(booking_context['check_out_date'])[:10] if booking_context.get('check_out_date') else None,
            'summary': f'Администратор: {action} заявки №{booking_context.get("application_number") or bid}' + (f' · место {bed_id}' if bed_id else f' · пул {pool_id}') + (f' · {str(booking_context["check_in_date"])[:10]} — {str(booking_context["check_out_date"])[:10]}' if booking_context.get('check_in_date') and booking_context.get('check_out_date') else ''),
        }
        _store_onec_system_event(db, event)
        db.commit()
        _schedule_onec_system_event(background_tasks, event)
        return {'ok':True,**({'refund_status':'RELEASE_PENDING'} if payment else {})}
    except HTTPException:
        db.rollback();raise
    except SQLAlchemyError as e:
        db.rollback()
        raise wrap_db_error(e)




class NewCategory(BaseModel):
    name:str


@app.post('/api/admin/categories')
def add_category(body:NewCategory,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    if not body.name.strip(): fail('Укажите название категории',422)
    try:
        cid=scalar(db,"""INSERT INTO dorm_booking.comfort_categories(organization_id,name)
          VALUES(:o,:name) RETURNING id""",o=oid,name=body.name.strip())
        log(db,u,'CATEGORY_CREATED','comfort_categories',cid)
        db.commit()
        return {'id':cid}
    except SQLAlchemyError as e:
        db.rollback()
        raise wrap_db_error(e)


@app.get('/api/admin/categories')
def admin_categories(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    return rows(db, """SELECT id,name,is_active,created_at FROM dorm_booking.comfort_categories
                    WHERE organization_id=:org ORDER BY is_active DESC,name,id""", org=oid)


class CategoryEdit(BaseModel):
    name: str=Field(min_length=1,max_length=150)
    is_active: bool=True


@app.put('/api/admin/categories/{category_id}')
def admin_category_update(category_id:int,body:CategoryEdit,
                          db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    current=row(db, """SELECT id,name,is_active FROM dorm_booking.comfort_categories
                      WHERE id=:id AND organization_id=:org FOR UPDATE""",id=category_id,org=oid)
    if not current:
        fail('Категория не найдена',404)
    if current['is_active'] and not body.is_active:
        pending=scalar(db, """SELECT 1 FROM dorm_booking.bookings bk
          JOIN dorm_booking.tariffs t ON t.id=bk.tariff_id
          WHERE t.comfort_category_id=:id AND t.organization_id=:org
            AND bk.status IN ('PENDING_ADMIN','CONFIRMED') LIMIT 1""",id=category_id,org=oid)
        if pending:
            fail('Категорию нельзя отключить при действующих бронированиях',409)
    try:
        db.execute(text("""UPDATE dorm_booking.comfort_categories
          SET name=:name,is_active=:active WHERE id=:id AND organization_id=:org"""),
          {'name':body.name.strip(),'active':body.is_active,'id':category_id,'org':oid})
        log(db,u,'CATEGORY_UPDATED','comfort_categories',category_id)
        db.commit()
        return {'ok':True}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


@app.get('/api/admin/amenities')
def amenity_list(q:str='',include_inactive:bool=False,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    return rows(db,"""SELECT id,code,name,amenity_group,organization_id,is_active FROM dorm_booking.amenity_definitions
      WHERE (is_active OR (organization_id=:o AND :include_inactive))
        AND (organization_id IS NULL OR organization_id=:o)
       AND (lower(name) LIKE :q OR lower(code) LIKE :q OR similarity(lower(name),:needle)>0.2)
      ORDER BY organization_id NULLS FIRST,name LIMIT 100""",o=oid,include_inactive=include_inactive,q='%'+q.lower()+'%',needle=q.lower())


class AmenityChangeRequestIn(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    amenity_group: str = 'OTHER'


AMENITY_GROUPS = ('FURNITURE','PERSONAL_KIT','HALLWAY','KITCHEN','BATHROOM','INFRASTRUCTURE','OTHER')


@app.get('/api/admin/amenity-requests')
def admin_amenity_change_requests(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    if u.get('platform_support_mode'):
        fail('Подача заявок на характеристики недоступна в режиме сопровождения',403)
    return rows(db, """SELECT status,review_note,created_at,reviewed_at
        FROM dorm_booking.amenity_change_requests
        WHERE organization_id_snapshot=:org
        ORDER BY created_at DESC,id DESC""", org=oid)


@app.post('/api/admin/amenity-requests', status_code=201)
def admin_submit_amenity_change_request(body:AmenityChangeRequestIn,
        db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    if u.get('platform_support_mode'):
        fail('Подача заявок на характеристики недоступна в режиме сопровождения',403)
    name=body.name.strip()
    if len(name)<2:
        fail('Название характеристики должно содержать не менее двух символов',422)
    if body.amenity_group not in AMENITY_GROUPS:
        fail('Неизвестная группа оснащения',422)
    org=row(db, 'SELECT id,short_name FROM dorm_booking.organizations WHERE id=:id', id=oid)
    if not org:
        fail('Организация не найдена',404)
    existing=row(db, """SELECT id,name FROM dorm_booking.amenity_definitions
        WHERE (organization_id=:org OR organization_id IS NULL)
          AND lower(btrim(name))=lower(btrim(:name)) LIMIT 1""", org=oid, name=name)
    if existing:
        fail(f'Характеристика «{existing["name"]}» уже есть в справочнике',409)
    pending=row(db, """SELECT id FROM dorm_booking.amenity_change_requests
        WHERE organization_id_snapshot=:org AND status='PENDING'
          AND lower(btrim(name))=lower(btrim(:name)) LIMIT 1""", org=oid, name=name)
    if pending:
        fail('Заявка с таким названием уже находится на рассмотрении',409)
    full_name=' '.join(str(u.get(k) or '').strip() for k in ('last_name','first_name','middle_name')).strip()
    try:
        request=row(db, """INSERT INTO dorm_booking.amenity_change_requests
          (organization_id,organization_id_snapshot,organization_short_name_snapshot,
           submitted_by_user_id,submitted_by_user_id_snapshot,submitted_by_login_snapshot,
           submitted_by_name_snapshot,name,amenity_group,status)
          VALUES (:org,:org_snapshot,:org_name,:user_id,:user_snapshot,:login,:full_name,
                  :name,:grp,'PENDING')
          RETURNING id,status,created_at""",
          org=oid,org_snapshot=oid,org_name=org['short_name'],user_id=u['id'],
          user_snapshot=u['id'],login=u.get('login') or '',full_name=full_name,
          name=name,grp=body.amenity_group)
        log(db,u,'AMENITY_CHANGE_REQUEST_SUBMITTED','amenity_change_requests',request['id'],
            f'Заявка на характеристику «{name}» направлена на модерацию',
            {'amenity_group':body.amenity_group,'organization_id':oid},org_id=oid)
        db.commit()
        return request
    except IntegrityError:
        db.rollback()
        fail('Такая заявка уже находится на рассмотрении',409)
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


class AmenityIn(BaseModel):
    code:Optional[str]=None
    name:str
    amenity_group:str='OTHER'


@app.post('/api/admin/amenities')
def add_amenity(body:AmenityIn,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    # Direct organization-local creation is intentionally disabled in v6.33.
    # New characteristics must pass platform moderation before entering the catalog.
    org_admin(u)
    if u.get('platform_support_mode'):
        fail('Подача заявок на характеристики недоступна в режиме сопровождения',403)
    fail('Новые характеристики добавляются через заявку на модерацию: POST /api/admin/amenity-requests',409)


class AmenityEdit(BaseModel):
    name: str=Field(min_length=1,max_length=200)
    amenity_group: str='OTHER'
    is_active: bool=True


@app.put('/api/admin/amenities/{amenity_id}')
def admin_edit_amenity(amenity_id:int,body:AmenityEdit,
                       db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    if body.amenity_group not in ('FURNITURE','PERSONAL_KIT','HALLWAY','KITCHEN',
                                  'BATHROOM','INFRASTRUCTURE','OTHER'):
        fail('Неизвестная группа оснащения',422)
    if not body.name.strip():
        fail('Укажите название характеристики',422)
    if not row(db,'''SELECT id FROM dorm_booking.amenity_definitions
                   WHERE id=:id AND organization_id=:org''',id=amenity_id,org=oid):
        fail('Характеристика не найдена или является общеплатформенной',404)
    try:
        db.execute(text('''UPDATE dorm_booking.amenity_definitions
          SET name=:name,amenity_group=:grp,is_active=:active
          WHERE id=:id AND organization_id=:org'''),
          {'name':body.name.strip(),'grp':body.amenity_group,'active':body.is_active,
           'id':amenity_id,'org':oid})
        log(db,u,'AMENITY_UPDATED','amenity_definitions',amenity_id)
        db.commit()
        return {'ok':True}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


class AmenityAssignmentIn(BaseModel):
    amenity_id: int
    target_type: str
    target_id: int
    quantity: Optional[float] = Field(default=None, ge=0)


ASSIGNABLE_AMENITY_TARGETS={'building':('buildings','building_id'),
    'category':('comfort_categories','comfort_category_id'),
    'floor':('floors','floor_id'),'block':('blocks','block_id'),
    'room':('rooms','room_id'),'bed':('beds','bed_id')}


@app.get('/api/admin/amenity-targets')
def admin_amenity_targets(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    return {
      'building':rows(db,"SELECT id,name FROM dorm_booking.buildings WHERE organization_id=:org ORDER BY name",org=oid),
      'category':rows(db,"SELECT id,name FROM dorm_booking.comfort_categories WHERE organization_id=:org ORDER BY name",org=oid),
      'floor':rows(db,"""SELECT f.id,concat(b.name,' · этаж ',f.floor_number) AS name
        FROM dorm_booking.floors f JOIN dorm_booking.buildings b ON b.id=f.building_id
        WHERE f.organization_id=:org ORDER BY b.name,f.floor_number""",org=oid),
      'block':rows(db,"""SELECT bl.id,concat(b.name,' · ',bl.name) AS name
        FROM dorm_booking.blocks bl JOIN dorm_booking.buildings b ON b.id=bl.building_id
        WHERE bl.organization_id=:org ORDER BY b.name,bl.name""",org=oid),
      'room':rows(db,"""SELECT r.id,concat(b.name,' · комната ',r.room_number) AS name
        FROM dorm_booking.rooms r JOIN dorm_booking.buildings b ON b.id=r.building_id
        WHERE r.organization_id=:org ORDER BY b.name,r.room_number""",org=oid),
      'bed':rows(db,"""SELECT bed.id,concat(b.name,' · комната ',r.room_number,' · место ',bed.bed_number) AS name
        FROM dorm_booking.beds bed JOIN dorm_booking.rooms r ON r.id=bed.room_id
        JOIN dorm_booking.buildings b ON b.id=r.building_id
        WHERE bed.organization_id=:org ORDER BY b.name,r.room_number,bed.bed_number""",org=oid)
    }


@app.get('/api/admin/amenity-values')
def admin_amenity_values(target_type:str,target_id:int,
                         db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    if target_type not in ASSIGNABLE_AMENITY_TARGETS:
        fail('Неизвестный тип объекта')
    table,col=ASSIGNABLE_AMENITY_TARGETS[target_type]
    if not row(db,f'SELECT id FROM dorm_booking.{table} WHERE id=:id AND organization_id=:o',id=target_id,o=oid):
        fail('Объект не найден',404)
    return rows(db,f"""SELECT av.id,av.amenity_id,av.quantity,a.name,a.code
       FROM dorm_booking.amenity_values av
       JOIN dorm_booking.amenity_definitions a ON a.id=av.amenity_id
       WHERE av.organization_id=:o AND av.{col}=:id AND av.is_present ORDER BY a.name""",
       o=oid,id=target_id)


@app.post('/api/admin/amenity-values')
def admin_assign_amenity(body:AmenityAssignmentIn,
                         db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    if body.target_type not in ASSIGNABLE_AMENITY_TARGETS:
        fail('Неизвестный тип объекта')
    table,col=ASSIGNABLE_AMENITY_TARGETS[body.target_type]
    if not row(db,f'SELECT id FROM dorm_booking.{table} WHERE id=:id AND organization_id=:o',
               id=body.target_id,o=oid):fail('Объект не найден',404)
    if not row(db,"""SELECT id FROM dorm_booking.amenity_definitions WHERE id=:id AND is_active
                     AND (organization_id IS NULL OR organization_id=:o)""",
               id=body.amenity_id,o=oid):fail('Характеристика не найдена',404)
    try:
        existing=row(db,f"""SELECT id FROM dorm_booking.amenity_values
          WHERE organization_id=:o AND amenity_id=:a AND {col}=:id""",
          o=oid,a=body.amenity_id,id=body.target_id)
        if existing:
            db.execute(text("""UPDATE dorm_booking.amenity_values
                  SET is_present=true,quantity=:qty WHERE id=:id"""),
                  {'qty':body.quantity,'id':existing['id']})
            value_id=existing['id']
        else:
            value_id=scalar(db,f"""INSERT INTO dorm_booking.amenity_values
              (organization_id,amenity_id,{col},is_present,quantity)
              VALUES(:o,:a,:id,true,:qty) RETURNING id""",
              o=oid,a=body.amenity_id,id=body.target_id,qty=body.quantity)
        log(db,u,'AMENITY_ASSIGNED','amenity_values',value_id,
            details={'target_type':body.target_type,'target_id':body.target_id})
        db.commit()
        return {'id':value_id}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


@app.delete('/api/admin/amenity-values/{assignment_id}')
def admin_remove_amenity(assignment_id:int,
                         db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    existing=row(db,'SELECT id FROM dorm_booking.amenity_values WHERE id=:id AND organization_id=:o',
                 id=assignment_id,o=oid)
    if not existing:
        fail('Назначение не найдено',404)
    try:
        db.execute(text('UPDATE dorm_booking.amenity_values SET is_present=false WHERE id=:id'),
                   {'id':assignment_id})
        log(db,u,'AMENITY_UNASSIGNED','amenity_values',assignment_id)
        db.commit()
        return {'ok':True}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


@app.get('/api/admin/users')
def admin_users(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    users=rows(db,"""SELECT id,login,last_name,first_name,middle_name,
      concat_ws(' ',last_name,first_name,middle_name) AS full_name,email,phone,gender,role,
      education_basis,citizenship_category,study_start_date,study_end_date,study_status,status,
      benefit,student_ticket_number,selected_student_card,education_program,course_number,
      education_level,study_form,group_name,faculty,allowed_dormitory_group,
      settlement_start_date,settlement_end_date,settlement_until_study_end
      FROM dorm_booking.users WHERE organization_id=:o AND deleted_at IS NULL ORDER BY id DESC""",o=oid)
    return enrich_student_violations(db, users, oid)


def budget_study_end_required(db: Session, organization_id: int) -> bool:
    """Single authoritative organization policy for manual entry and Excel import.

    An organization without configured rules has the default (False) setting;
    availability and publication continue to require configured booking rules.
    """
    rules = rows(db, """SELECT budget_requires_study_end
                    FROM dorm_booking.booking_rules WHERE organization_id=:o""",
                 o=organization_id)
    return bool(rules and rules[0].get('budget_requires_study_end', False))


STUDENT_BENEFITS = ('БВИ', 'Инвалид', 'Сироты', 'Участник специальной военной операции',
                    'Ребенок участника специальной военной операции')

SETTLEMENT_GROUP_CATEGORIES = {
    'VO_DORM6_PETERHOF': ('VO', 'DORM_6', 'PETERHOF'),
    'PETERHOF': ('PETERHOF',),
    'DORM11_PETERHOF': ('DORM_11', 'PETERHOF'),
    'NONE': (),
}
SETTLEMENT_GROUP_LABELS = {
    'VO_DORM6_PETERHOF': 'ВО + Общ. №6 + Петергоф',
    'PETERHOF': 'Петергоф',
    'DORM11_PETERHOF': 'Общ. №11 + Петергоф',
    'NONE': '×',
}
SETTLEMENT_CATEGORY_LABELS = {
    'VO': 'ВО', 'DORM_6': 'Общ. №6', 'PETERHOF': 'Петергоф', 'DORM_11': 'Общ. №11',
}


VIOLATION_DEBT = 'Наличие дебиторской задолженности'
VIOLATION_RULES = 'Нарушение правил проживания в общежитии'
LEGACY_VIOLATION_REASON = 'Причина запрета пока не указана. Обратитесь к администратору организации.'


def normalize_violations(first, second, reason, *, required=False):
    def binary(value):
        if value is None or (isinstance(value, str) and not value.strip()):
            if required:
                raise ValueError('Укажите 0 или 1 в обоих столбцах «Нарушение №1» и «Нарушение №2».')
            return 0
        if isinstance(value, bool) or str(value).strip() not in ('0', '1', '0.0', '1.0'):
            raise ValueError('Нарушение №1 и №2: допускаются только 0 или 1.')
        return int(float(value))
    a, b = binary(first), binary(second)
    reason = str(reason or '').strip()
    if a or b:
        reason = '; '.join(label for flag, label in ((a, VIOLATION_DEBT), (b, VIOLATION_RULES)) if flag)
    elif required and (not reason or reason.casefold().rstrip('.:; -') in ('прочее', LEGACY_VIOLATION_REASON.casefold().rstrip('.:; -'))):
        raise ValueError('Причина: при двух нулях укажите конкретную причину (Прочее).')
    if len(reason) > 2000:
        raise ValueError('Причина: не более 2000 символов.')
    return a, b, reason


def student_restrictions(db, organization_id, login=None):
    # A NONE on any live ticket blocks the home university for this login.
    # Reasons now live on users; each ticket carries the same login-wide values.
    found = rows(db, """SELECT DISTINCT ON (lower(blocked.login)) lower(blocked.login) AS login_key,
        blocked.violation_1, blocked.violation_2, blocked.violation_reason
        FROM dorm_booking.users blocked
        WHERE blocked.organization_id=:org AND blocked.role='STUDENT' AND blocked.deleted_at IS NULL
          AND blocked.allowed_dormitory_group='NONE'
          AND (CAST(:login AS text) IS NULL OR lower(blocked.login)=lower(:login))
        ORDER BY lower(blocked.login), (blocked.violation_reason IS NULL), blocked.id""", org=organization_id, login=login)
    return {r['login_key']: {'settlement_blocked': True, 'violation_1': int(r.get('violation_1') or 0),
            'violation_2': int(r.get('violation_2') or 0), 'violation_reason': r.get('violation_reason') or '',
            'message': (('Прочее: ' if not (r.get('violation_1') or r.get('violation_2')) and not str(r.get('violation_reason') or '').casefold().startswith('прочее:') else '') + r['violation_reason']) if r.get('violation_reason') else LEGACY_VIOLATION_REASON}
            for r in found if 'login_key' in r}


def student_restriction(db, user):
    if not user or user.get('role') != 'STUDENT' or not user.get('organization_id') or not user.get('login'):
        return {}
    return student_restrictions(db, user['organization_id'], user['login']).get(str(user['login']).lower(), {})


def apply_student_violations(db, org, login, values=None):
    # All callers already hold the same per-login transaction advisory lock.
    # Persist identical values on every non-deleted ticket of this login/tenant.
    blocked = scalar(db, """SELECT EXISTS(SELECT 1 FROM dorm_booking.users
        WHERE organization_id=:org AND lower(login)=lower(:login) AND role='STUDENT'
          AND deleted_at IS NULL AND allowed_dormitory_group='NONE')""", org=org, login=login)
    if not blocked:
        db.execute(text("""UPDATE dorm_booking.users
            SET violation_1=0, violation_2=0, violation_reason=NULL
            WHERE organization_id=:org AND lower(login)=lower(:login) AND role='STUDENT'
              AND deleted_at IS NULL
              AND (violation_1<>0 OR violation_2<>0 OR violation_reason IS NOT NULL)"""), {'org':org,'login':login})
    elif values is not None and values[2]:
        try:
            a,b,reason=normalize_violations(*values, required=True)
        except ValueError as exc:
            fail(str(exc),422)
        db.execute(text("""UPDATE dorm_booking.users
            SET violation_1=:a, violation_2=:b, violation_reason=:reason
            WHERE organization_id=:org AND lower(login)=lower(:login) AND role='STUDENT'
              AND deleted_at IS NULL
              AND (violation_1 IS DISTINCT FROM :a OR violation_2 IS DISTINCT FROM :b
                   OR violation_reason IS DISTINCT FROM :reason)"""),
            {'org':org,'login':login,'a':a,'b':b,'reason':reason})


def enrich_student_violations(db, users, org):
    restrictions = student_restrictions(db, org)
    for user in users:
        if user.get('role') == 'STUDENT':
            user.update(restrictions.get(str(user['login']).lower(), {'settlement_blocked':False,'violation_1':0,'violation_2':0,'violation_reason':''}))
    return users


def require_student_booking_permission(db, user, *, lock=False):
    if user.get('role') != 'STUDENT':
        return
    if not user.get('login') and not str(user.get('student_ticket_number') or '').strip():
        return
    if lock:
        db.execute(text('SELECT pg_advisory_xact_lock(hashtext(:org),hashtext(:login))'),
                   {'org':str(user['organization_id']),'login':str(user['login']).lower()})
    # The login is the booking identity: every non-deleted ticket is treated as active.
    cards = student_login_cards(db, user)
    if not any(str(card.get('student_ticket_number') or '').strip() for card in cards):
        fail('Для этого логина не найден студенческий билет. Обратитесь к администратору организации.', 409)


def student_dormitory_assignment_required(db: Session, organization_id: int, rules: Optional[dict] = None) -> bool:
    if rules is not None:
        return rules.get('require_student_dormitory_assignment') is True
    # The API always supplies a SQLAlchemy Session. Lightweight test doubles and
    # callers without a database context must not accidentally enable the policy.
    if not isinstance(db, Session):
        return False
    setting = row(db,
        'SELECT require_student_dormitory_assignment FROM dorm_booking.booking_rules WHERE organization_id=:org', org=organization_id)
    return bool(setting and setting.get('require_student_dormitory_assignment') is True)


def _as_date(value):
    if value is None or isinstance(value, date):
        return value
    if isinstance(value, str):
        return date.fromisoformat(value[:10])
    return value


def validate_student_settlement_fields(group, start_date, end_date, until_study_end, study_end_date=None):
    """Validate student settlement groups and their exact calendar end dates.

    NULL group means not processed; NONE is an explicit prohibition. When
    until_study_end is selected, settlement_end_date is persisted as the exact
    study_end_date (without adding a day).
    """
    group = (group or '').strip() or None
    if group is not None and group not in SETTLEMENT_GROUP_CATEGORIES:
        raise ValueError('Доступные общежития: выберите одну из утверждённых комбинаций.')
    start_date = _as_date(start_date)
    end_date = _as_date(end_date)
    study_end_date = _as_date(study_end_date)
    until_study_end = bool(until_study_end)
    if until_study_end:
        if not start_date:
            raise ValueError('Для периода «до окончания срока обучения» укажите дату начала поселения.')
        if not study_end_date:
            raise ValueError('Нельзя выбрать «до окончания срока обучения»: у студента не заполнена дата окончания обучения.')
        # Keep the actual study end date in settlement_end_date. The flag is
        # retained for display/compatibility, but the date column is populated.
        end_date = study_end_date
        if end_date < start_date:
            raise ValueError('Дата окончания обучения не может быть раньше даты начала поселения.')
    elif start_date or end_date:
        if not start_date or not end_date:
            raise ValueError('Укажите обе даты поселения или выберите «до окончания срока обучения».')
        if end_date < start_date:
            raise ValueError('Дата окончания поселения не может быть раньше даты начала.')
        approved = ((9, 15, 6, 30), (10, 15, 6, 30), (8, 29, 7, 31), (9, 15, 7, 31))
        if end_date.year != start_date.year + 1 or (start_date.month, start_date.day, end_date.month, end_date.day) not in approved:
            raise ValueError('Допустимые периоды: 15.09–30.06, 15.10–30.06, 29.08–31.07 или 15.09–31.07 следующего года.')
    return group, start_date, end_date, until_study_end


def student_settlement_policy(db: Session, user: Optional[dict], rules: Optional[dict] = None):
    if not user or user.get('role') != 'STUDENT' or not user.get('organization_id'):
        return {'enabled': False, 'categories': (), 'start_date': None, 'end_date': None, 'until_study_end': False}
    enabled = student_dormitory_assignment_required(db, int(user['organization_id']), rules=rules)
    if not enabled:
        return {'enabled': False, 'categories': (), 'start_date': None, 'end_date': None, 'until_study_end': False}
    group = user.get('allowed_dormitory_group')
    categories = SETTLEMENT_GROUP_CATEGORIES.get(group, ())
    start_date = _as_date(user.get('settlement_start_date'))
    until_study_end = bool(user.get('settlement_until_study_end'))
    end_date = _as_date(user.get('study_end_date') if until_study_end else user.get('settlement_end_date'))
    return {'enabled': True, 'group': group, 'categories': categories,
            'start_date': start_date, 'end_date': end_date, 'until_study_end': until_study_end}


def student_settlement_period_allowed(policy: dict, start: Optional[date], finish: Optional[date]) -> bool:
    if not policy.get('enabled'):
        return True
    if not policy.get('categories') or not policy.get('start_date') or not policy.get('end_date') or not start or not finish:
        return False
    return start >= policy['start_date'] and finish <= policy['end_date'] and finish > start


def student_card_building_permission(card: dict, building: dict, policy: dict, today: date) -> tuple[bool, str]:
    if card.get('study_status', 'STUDYING') != 'STUDYING':
        return False, 'Студент не обучается по этому билету'
    if card.get('education_basis') not in ('BUDGET', 'PAID') or card.get('gender') not in ('MALE','FEMALE') or card.get('citizenship_category') not in ('RUSSIAN','FOREIGN'):
        return False, 'Не заполнены обязательные характеристики билета'
    if building.get('gender_policy') in ('MALE','FEMALE','CONFLICT') and building['gender_policy'] != card.get('gender'):
        return False, 'Ограничение общежития по полу'
    if building['organization_id'] != card['organization_id']:
        return True, 'Действующее партнёрство; действуют правила партнёра'
    if not policy.get('enabled'):
        return True, 'Ограничения по назначению не включены'
    if building.get('settlement_category') not in policy.get('categories', ()):
        return False, 'Общежитие не назначено этому билету'
    if not policy.get('start_date') or not policy.get('end_date'):
        return False, 'Не назначен полный период поселения'
    if policy['end_date'] < today or policy['end_date'] < policy['start_date']:
        return False, 'Назначенный период поселения завершён или некорректен'
    study_end = _as_date(card.get('study_end_date'))
    if card['education_basis']=='BUDGET' and not study_end and policy.get('budget_requires_study_end'):
        return False, 'Не указана обязательная дата окончания обучения'
    if card['education_basis']=='BUDGET' and study_end and study_end < max(today,policy['start_date']):
        return False, 'Срок обучения завершён до начала доступного периода'
    return True, 'Общежитие назначено на указанный период'


STUDENT_LOGIN_CARDS_SQL = """SELECT id,organization_id,role,student_ticket_number,education_basis,
    study_status,gender,citizenship_category,study_end_date,allowed_dormitory_group,
    settlement_start_date,settlement_end_date,settlement_until_study_end
    FROM dorm_booking.users WHERE organization_id=:org AND lower(login)=lower(:login)
      AND role='STUDENT' AND deleted_at IS NULL ORDER BY id"""

def student_login_cards(db: Session, user: dict) -> list[dict]:
    """Return every ticket profile belonging to the authenticated student login."""
    if not user or user.get('role') != 'STUDENT':
        return []
    cached = user.get('_student_login_cards')
    if isinstance(cached, list):
        return cached
    # Non-Session test doubles and legacy helper callers only carry one profile.
    if not isinstance(db, Session) or not user.get('login'):
        return [dict(user)]
    cards = rows(db, STUDENT_LOGIN_CARDS_SQL, org=user['organization_id'], login=user['login'])
    cards = [card for card in cards if card.get('id') is not None and card.get('role') == 'STUDENT']
    if not cards:
        cards = [dict(user)]
    if isinstance(user, dict):
        user['_student_login_cards'] = cards
    return cards

def student_card_profile_eligible(card: dict) -> bool:
    """Basic profile checks shared by all booking paths."""
    return bool(
        card.get('study_status', 'STUDYING') == 'STUDYING'
        and card.get('education_basis') in ('BUDGET', 'PAID')
        and ('gender' not in card or card.get('gender') in ('MALE', 'FEMALE'))
        and ('citizenship_category' not in card or card.get('citizenship_category') in ('RUSSIAN', 'FOREIGN'))
        and ('student_ticket_number' not in card or str(card.get('student_ticket_number') or '').strip())
    )

def student_booking_today(db) -> date:
    try:
        return clock_date(db)
    except AttributeError:
        # Lightweight test doubles have no SQL execution API.
        return date.today()


def booking_start_window(today: date, rules: Optional[dict]) -> tuple[date, date]:
    """Return the inclusive arrival window configured by the organization."""
    rules = rules or {}
    min_days = int(rules.get('start_min_days') if rules.get('start_min_days') is not None else 1)
    max_days = min(7, int(rules.get('start_max_days') if rules.get('start_max_days') is not None else 7))
    return today + timedelta(days=min_days), today + timedelta(days=max_days)


def student_card_booking_period(db: Session, card: dict, check_in: date, *,
                                host_org_id: Optional[int] = None,
                                rules: Optional[dict] = None,
                                policy: Optional[dict] = None) -> Optional[tuple[date, str, dict]]:
    """Compute one ticket's valid stay window, including its assigned home period."""
    if not student_card_profile_eligible(card):
        return None
    rule_org = host_org_id or card['organization_id']
    rules = rules or row(db, """SELECT start_min_days,start_max_days,paid_max_months,
        budget_requires_study_end,require_student_dormitory_assignment
        FROM dorm_booking.booking_rules WHERE organization_id=:org""", org=rule_org)
    if not rules:
        return None
    policy = policy if policy is not None else (
        student_settlement_policy(db, card, rules=rules) if not host_org_id else {'enabled': False})
    today = student_booking_today(db)
    if policy.get('enabled'):
        if (not policy.get('categories') or not policy.get('start_date') or not policy.get('end_date')
                or check_in < policy['start_date'] or policy['end_date'] < today):
            return None
    selection = 'FIXED_DATES'
    if card.get('education_basis') == 'BUDGET':
        study_end = _as_date(card.get('study_end_date'))
        if not study_end:
            fixed_assignment = bool(policy.get('enabled') and policy.get('categories')
                and policy.get('start_date') and policy.get('end_date') and not policy.get('until_study_end'))
            budget_end_required = rules.get('budget_requires_study_end')
            if budget_end_required is None:
                budget_end_required = budget_study_end_required(db, int(card['organization_id']))
            if not fixed_assignment or bool(budget_end_required):
                return None
            finish = policy['end_date']
        else:
            finish, selection = study_end, 'STUDY_END'
    elif card.get('education_basis') == 'PAID':
        months = int(rules.get('paid_max_months') or 0)
        if months <= 0:
            return None
        finish = add_calendar_months(check_in, months)
    else:
        return None
    if policy.get('enabled'):
        previous_finish = finish
        finish = min(finish, policy['end_date'])
        if policy.get('until_study_end') and finish == policy['end_date']:
            selection = 'STUDY_END'
        elif finish < previous_finish:
            selection = 'FIXED_DATES'
    if finish <= check_in:
        return None
    return finish, selection, policy

def student_login_booking_candidates(db: Session, user: dict, check_in: date, *,
                                     host_org_id: Optional[int] = None,
                                     building_id: Optional[int] = None) -> list[dict]:
    """Eligible card profiles ordered by longest stay for a target building."""
    cards = student_login_cards(db, user)
    building = None
    if building_id is not None:
        building = row(db, """SELECT id,organization_id,settlement_category,gender_policy
            FROM dorm_booking.buildings WHERE id=:id""", id=building_id)
        if not building:
            return []
        if int(building['organization_id']) != int(user['organization_id']) and not host_org_id:
            if not scalar(db, 'SELECT dorm_booking.partner_can_book(:org,:host)',
                          org=user['organization_id'],host=building['organization_id']):
                return []
    rule_org = host_org_id or user['organization_id']
    rules = row(db, """SELECT start_min_days,start_max_days,paid_max_months,
        budget_requires_study_end,require_student_dormitory_assignment
        FROM dorm_booking.booking_rules WHERE organization_id=:org""", org=rule_org)
    if not rules:
        return []
    today = student_booking_today(db)
    earliest_start, latest_start = booking_start_window(today, rules)
    if not earliest_start <= check_in <= latest_start:
        return []
    candidates = []
    for card in cards:
        policy = student_settlement_policy(db, card, rules=rules) if not host_org_id else {'enabled': False}
        if building is not None:
            allowed, _reason = student_card_building_permission(card, building, policy, student_booking_today(db))
            if not allowed:
                continue
        period = student_card_booking_period(db, card, check_in, host_org_id=host_org_id,
                                             rules=rules, policy=policy)
        if not period:
            continue
        finish, selection, policy = period
        candidates.append({'card': card, 'start': check_in, 'finish': finish, 'selection': selection,
                           'policy': policy, 'rules': rules})
    candidates.sort(key=lambda item: (item['finish'], -int(item['card'].get('id') or 0)), reverse=True)
    return candidates

def student_login_catalog_candidates(db: Session, user: dict, earliest_start: date, *,
                                     building_id: Optional[int] = None,
                                     host_org_id: Optional[int] = None) -> list[dict]:
    """For a default search, resolve each ticket from its own earliest start date."""
    cards = student_login_cards(db,user)
    building = None
    if building_id is not None:
        building = row(db, """SELECT id,organization_id,settlement_category,gender_policy
            FROM dorm_booking.buildings WHERE id=:id""",id=building_id)
        if not building:
            return []
        if int(building['organization_id']) != int(user['organization_id']) and not host_org_id:
            if not scalar(db,'SELECT dorm_booking.partner_can_book(:org,:host)',
                          org=user['organization_id'],host=building['organization_id']):
                return []
    rule_org = host_org_id or user['organization_id']
    rules = row(db, """SELECT start_min_days,start_max_days,paid_max_months,
        budget_requires_study_end,require_student_dormitory_assignment
        FROM dorm_booking.booking_rules WHERE organization_id=:org""",org=rule_org)
    if not rules:
        return []
    today = student_booking_today(db)
    candidates = []
    for card in cards:
        policy = student_settlement_policy(db,card,rules=rules) if not host_org_id else {'enabled':False}
        card_start = earliest_start
        if policy.get('enabled'):
            if not policy.get('categories') or not policy.get('start_date'):
                continue
            card_start = max(card_start,policy['start_date'])
        earliest_start, latest_start = booking_start_window(today, rules)
        if not earliest_start <= card_start <= latest_start:
            continue
        if building is not None:
            allowed,_reason = student_card_building_permission(card,building,policy,today)
            if not allowed:
                continue
        period = student_card_booking_period(db,card,card_start,host_org_id=host_org_id,
                                             rules=rules,policy=policy)
        if not period:
            continue
        finish,selection,policy = period
        candidates.append({'card':card,'start':card_start,'finish':finish,'selection':selection,
                           'policy':policy,'rules':rules})
    candidates.sort(key=lambda item:(item['finish'],-int(item['card'].get('id') or 0)),reverse=True)
    return candidates

def student_offer_booking_context(db: Session, user: dict, mode: str, offer_id: int,
                                  building_id: int, check_in: date,
                                  host_org_id: Optional[int] = None) -> tuple[dict, date, str, int, dict]:
    """Pick the longest-period ticket that can actually use this offer's tariff."""
    if mode == 'EXACT_BED':
        offer = row(db, """SELECT b.organization_id,r.building_id,r.comfort_category_id,r.capacity,b.tariff_id
            FROM dorm_booking.beds b JOIN dorm_booking.rooms r ON r.id=b.room_id
            WHERE b.id=:id AND b.status='ACTIVE'""", id=offer_id)
    elif mode == 'QUOTA':
        offer = row(db, """SELECT organization_id,building_id,comfort_category_id,room_capacity AS capacity
            FROM dorm_booking.quota_pools WHERE id=:id AND status='ACTIVE'""", id=offer_id)
    else:
        fail('Неизвестный режим бронирования')
    if not offer:
        fail('Предложение не найдено', 404)
    if not isinstance(db, Session):
        finish,selection=booking_period_for_person(db,user,check_in,None,host_org_id=host_org_id)
        card=user
        tariff_id=scalar(db, """SELECT dorm_booking.assigned_tariff_id(
            :mode,:item,:org,:building,:comfort,CAST(:capacity AS smallint),:occupant,:citizenship,:start)""",
            mode=mode,item=offer_id,org=offer['organization_id'],building=offer['building_id'],
            comfort=offer['comfort_category_id'],capacity=offer['capacity'],
            occupant=card['education_basis'],citizenship=card['citizenship_category'],start=check_in)
        if tariff_id is None: fail('Для выбранного варианта не найден подходящий тариф',409)
        return card,finish,selection,int(tariff_id),offer
    candidates = student_login_booking_candidates(db, user, check_in,
        host_org_id=host_org_id, building_id=building_id)
    for candidate in candidates:
        card = candidate['card']
        tariff_id = scalar(db, """SELECT dorm_booking.assigned_tariff_id(
            :mode,:item,:org,:building,:comfort,CAST(:capacity AS smallint),:occupant,:citizenship,:start)""",
            mode=mode,item=offer_id,org=offer['organization_id'],building=offer['building_id'],
            comfort=offer['comfort_category_id'],capacity=offer['capacity'],
            occupant=card['education_basis'],citizenship=card['citizenship_category'],start=check_in)
        if tariff_id is not None:
            return card, candidate['finish'], candidate['selection'], int(tariff_id), offer
    fail('Ни один из активных студенческих билетов не даёт доступ к этому варианту проживания и подходящему тарифу.', 409)


@app.get('/api/account/student-card/placement-matrix')
def student_card_placement_matrix(db: Session=Depends(db_session), u: dict=Depends(current_user)):
    roles(u, 'STUDENT')
    org = u['organization_id']
    rules = row(db, "SELECT require_student_dormitory_assignment,budget_requires_study_end FROM dorm_booking.booking_rules WHERE organization_id=:org", org=org) or {}
    cards = rows(db, """SELECT id,organization_id,role,status,student_ticket_number,education_basis,study_status,
        gender,citizenship_category,study_end_date,allowed_dormitory_group,settlement_start_date,
        settlement_end_date,settlement_until_study_end
        FROM dorm_booking.users WHERE organization_id=:org AND lower(login)=lower(:login)
          AND role='STUDENT' AND deleted_at IS NULL ORDER BY id""", org=org,login=u['login'])
    buildings = rows(db, """SELECT b.id,b.name,b.organization_id,b.settlement_category,b.gender_policy,
        COALESCE(NULLIF(o.short_name,''),o.name) AS organization_name
        FROM dorm_booking.buildings b JOIN dorm_booking.organizations o ON o.id=b.organization_id
        WHERE b.status='ACTIVE' AND o.status='ACTIVE' AND o.platform_blocked_at IS NULL
          AND (b.organization_id=:org OR dorm_booking.building_can_book(:org,b.id))
        ORDER BY (b.organization_id<>:org),o.short_name,b.name,b.id""",org=org)
    today = clock_date(db)
    restriction = student_restriction(db, u)
    policies = {card['id']:{**student_settlement_policy(db,card,rules=rules),
                            'budget_requires_study_end':bool(rules.get('budget_requires_study_end'))} for card in cards}
    result_cards = [{'id':card['id'],'student_ticket_number':card['student_ticket_number'],
                     'selected':card['id']==u['id'], 'start_date':policies[card['id']]['start_date'],
                     'end_date':policies[card['id']]['end_date']} for card in cards]
    result_buildings = []
    for building in buildings:
        permissions = {}
        for card in cards:
            home_blocked = bool(restriction and int(building['organization_id']) == int(org))
            allowed, reason = ((False, restriction['message']) if home_blocked
                               else student_card_building_permission(card,building,policies[card['id']],today))
            permissions[str(card['id'])] = {'allowed':allowed,'reason':reason}
        result_buildings.append({'id':building['id'],'name':building['name'],
            'organization_name':building['organization_name'],'partner':building['organization_id']!=org,
            'permissions':permissions})
    return {'enabled':bool(rules.get('require_student_dormitory_assignment')),
            'selected_card_id':u['id'],'cards':result_cards,'buildings':result_buildings}


def partner_host_id(db: Session, user: Optional[dict], building_id: int) -> Optional[int]:
    if not user or user.get('role') != 'STUDENT' or not building_id:
        return None
    return scalar(db, """SELECT b.organization_id FROM dorm_booking.buildings b
        WHERE b.id=:id AND b.organization_id<>:org
          AND dorm_booking.building_can_book(:org,b.id)""",
        id=building_id, org=user['organization_id'])


def is_partner_building(db: Session, user: Optional[dict], building_id: int) -> bool:
    return bool(partner_host_id(db, user, building_id))


def enforce_student_settlement_eligibility(db: Session, user: dict, building_id: int,
                                            start: Optional[date] = None, finish: Optional[date] = None):
    """Allow the building when at least one active ticket grants access."""
    if is_partner_building(db, user, building_id):
        return {'enabled': False, 'partner_rules': True}
    restriction = student_restriction(db, user)
    if restriction:
        fail('Бронирование в общежитиях вашей организации запрещено: ' + restriction['message'],403)
    rules = row(db, """SELECT start_min_days FROM dorm_booking.booking_rules WHERE organization_id=:org""",
                org=user['organization_id']) or {'start_min_days': 1}
    min_days = int(rules.get('start_min_days') if rules.get('start_min_days') is not None else 1)
    check_in = start or (student_booking_today(db) + timedelta(days=min_days))
    candidates = (student_login_catalog_candidates(db,user,check_in,building_id=building_id)
                  if start is None else
                  student_login_booking_candidates(db,user,check_in,building_id=building_id))
    eligible = [item for item in candidates if finish is None or item['finish'] >= finish]
    if not eligible:
        fail('Ни один из активных студенческих билетов не разрешает это общежитие на выбранный период.', 403)
    return max(eligible, key=lambda item: item['finish'])['policy']


def validate_student_details(benefit, ticket):
    benefit=(benefit or '').strip() or None
    ticket=(ticket or '').strip() or None
    if benefit and benefit not in STUDENT_BENEFITS:
        raise ValueError('Льгота: выберите значение из справочника')
    if ticket and len(ticket)>100:
        raise ValueError('Номер студенческого билета: не более 100 символов')
    return benefit,ticket


class NewStudentIn(BaseModel):
    login: str = Field(min_length=2, max_length=160)
    last_name: str = Field(min_length=1, max_length=150)
    first_name: str = Field(min_length=1, max_length=150)
    middle_name: Optional[str] = None
    email: Optional[str] = Field(default=None,max_length=320)
    phone: Optional[str] = Field(default=None,max_length=32)
    password: str = Field(min_length=12, max_length=128)
    gender: str
    citizenship_category: str
    role: str = 'STUDENT'
    education_basis: Optional[str] = None
    study_status: Optional[str] = 'STUDYING'
    study_start_date: Optional[date] = None
    study_end_date: Optional[date] = None
    faculty: Optional[str] = Field(default=None, max_length=255)
    education_program: Optional[str] = Field(default=None, max_length=255)
    course_number: Optional[int] = Field(default=None, ge=1, le=20)
    education_level: Optional[str] = None
    study_form: Optional[str] = None
    group_name: Optional[str] = Field(default=None, max_length=100)
    benefit: Optional[str] = None
    student_ticket_number: Optional[str] = Field(default=None, max_length=100)
    allowed_dormitory_group: Optional[str] = None
    violation_1: Optional[int] = Field(default=None, ge=0, le=1, strict=True)
    violation_2: Optional[int] = Field(default=None, ge=0, le=1, strict=True)
    violation_reason: Optional[str] = Field(default=None, max_length=2000)
    settlement_start_date: Optional[date] = None
    settlement_end_date: Optional[date] = None
    settlement_until_study_end: bool = False


@app.post('/api/admin/users')
def admin_create_student(body: NewStudentIn, db: Session=Depends(db_session),
                         u: dict=Depends(current_user)):
    """Create a student-card profile or another administrator in the same organization."""
    oid = org_admin(u)
    if body.role not in ('STUDENT', 'ORG_ADMIN'):
        fail('В этой форме допускаются роли «Студент» и «Администратор организации».', 422)
    if body.gender not in ('MALE', 'FEMALE') or body.citizenship_category not in ('RUSSIAN', 'FOREIGN'):
        fail('Неверный пол или гражданство')

    valid_study_status = ('STUDYING', 'GRADUATED', 'EXPELLED', 'INACTIVE')
    valid_education_level = ('BACHELOR', 'SPECIALIST', 'MASTER', 'POSTGRADUATE', 'RESIDENCY', 'ASSISTANTSHIP', 'SECONDARY_VOCATIONAL')
    valid_study_form = ('FULL_TIME', 'PART_TIME', 'EXTRAMURAL')
    if body.role == 'STUDENT':
        if body.education_basis not in ('BUDGET', 'PAID'):
            fail('Неверная основа обучения')
        if body.study_status not in valid_study_status:
            fail('Неверный статус обучения', 422)
        if body.education_level and body.education_level not in valid_education_level:
            fail('Неверный уровень образования', 422)
        if body.study_form and body.study_form not in valid_study_form:
            fail('Неверная форма обучения', 422)
        if body.study_start_date and body.study_end_date and body.study_end_date < body.study_start_date:
            fail('Дата окончания обучения не может быть раньше даты начала', 422)
        if (body.education_basis == 'BUDGET' and not body.study_end_date
                and budget_study_end_required(db, oid)):
            fail('Для бюджетников этой организации дата окончания обучения обязательна: '
                 'в настройках включено «Для бюджетников требовать размещение до окончания обучения».', 422)

    try:
        benefit, ticket = validate_student_details(body.benefit, body.student_ticket_number)
        if body.role == 'STUDENT':
            placement_group, settlement_start, settlement_end, settlement_until = validate_student_settlement_fields(
                body.allowed_dormitory_group, body.settlement_start_date, body.settlement_end_date,
                body.settlement_until_study_end, body.study_end_date)
        else:
            placement_group, settlement_start, settlement_end, settlement_until = None, None, None, False
    except ValueError as exc:
        fail(str(exc), 422)
    if body.role != 'STUDENT' and (benefit or ticket or body.education_basis or body.education_program
            or body.course_number or body.education_level or body.study_form or body.group_name
            or body.allowed_dormitory_group or body.settlement_start_date or body.settlement_end_date or body.settlement_until_study_end):
        fail('Учебные характеристики, льгота и номер студенческого билета доступны только студентам', 422)

    try:
        violations = normalize_violations(body.violation_1, body.violation_2, body.violation_reason,
                                          required=placement_group == 'NONE')
        if placement_group != 'NONE' and any(violations):
            fail('Нарушения задаются при запрете поселения (×).', 422)
    except ValueError as exc:
        fail(str(exc), 422)
    login = body.login.strip()
    try:
        db.execute(text('SELECT pg_advisory_xact_lock(hashtext(:org),hashtext(:login))'),
                   {'org': str(oid), 'login': login.casefold()})
        existing = rows(db, '''SELECT id,login,role,password_hash,last_name,first_name,middle_name,
            gender,citizenship_category,student_ticket_number,status,deleted_at,email,phone
            FROM dorm_booking.users WHERE organization_id=:org AND lower(login)=lower(:login)
            ORDER BY id FOR UPDATE''', org=oid, login=login)
        if existing and (body.role != 'STUDENT' or any(item['role'] != 'STUDENT' for item in existing)):
            fail('Этот логин уже используется другой учётной записью.', 409)
        if any(item.get('deleted_at') for item in existing):
            fail('Этот логин принадлежит удалённой учётной записи. Используйте другой логин.', 409)

        contact_email=(body.email or '').strip() or None
        contact_phone=(body.phone or '').strip() or None
        if existing:
            for field,value in (('email',contact_email),('phone',contact_phone)):
                if value is not None and value != existing[0].get(field):
                    fail('Контактные данные общего логина изменяйте через редактирование пользователя.',422)
            contact_email=existing[0].get('email')
            contact_phone=existing[0].get('phone')
            identity = (body.last_name.strip().casefold(), body.first_name.strip().casefold(),
                        (body.middle_name or '').strip().casefold(), body.gender, body.citizenship_category)
            existing_identity = {(str(item.get('last_name') or '').strip().casefold(),
                                  str(item.get('first_name') or '').strip().casefold(),
                                  str(item.get('middle_name') or '').strip().casefold(),
                                  item.get('gender'), item.get('citizenship_category')) for item in existing}
            if existing_identity != {identity}:
                fail('Для одного логина ФИО, пол и гражданство должны совпадать во всех студенческих билетах.', 422)
            if any(not verify_hash(body.password, item['password_hash']) for item in existing):
                fail('Для дополнительного студенческого билета используйте пароль существующего логина.', 422)
            if not ticket:
                fail('Для дополнительной строки этого логина укажите номер студенческого билета.', 422)
            if any(item['status']=='BLOCKED' for item in existing) or not any(item['status'] in ('ACTIVE','PENDING') for item in existing):
                fail('Логин заблокирован. Сначала разблокируйте студента.', 409)
            password_hash = existing[0]['password_hash']
            account_status = 'ACTIVE' if any(item['status'] == 'ACTIVE' for item in existing) else 'PENDING'
        else:
            password_hash = make_hash(body.password)
            account_status = 'ACTIVE' if body.role == 'ORG_ADMIN' else 'PENDING'

        uid = scalar(db, '''INSERT INTO dorm_booking.users
           (organization_id,login,last_name,first_name,middle_name,email,phone,gender,citizenship_category,
            role,password_hash,study_status,study_start_date,study_end_date,education_basis,faculty,
            education_program,course_number,education_level,study_form,group_name,status,benefit,student_ticket_number,
            allowed_dormitory_group,settlement_start_date,settlement_end_date,settlement_until_study_end)
           VALUES(:org,:login,:last,:first,:middle,:email,:phone,:gender,:cit,:role,:password_hash,:study_status,:study_start,
            :study_end,:basis,:faculty,:program,:course,:level,:form,:group_name,:status,:benefit,:ticket,
            :placement_group,:settlement_start,:settlement_end,:settlement_until)
           RETURNING id''',
           org=oid, login=login, last=body.last_name.strip(), first=body.first_name.strip(),
           middle=body.middle_name.strip() if body.middle_name else None,
           email=contact_email, phone=contact_phone,
           gender=body.gender, cit=body.citizenship_category, password_hash=password_hash,
           role=body.role, study_status=body.study_status if body.role == 'STUDENT' else None,
           study_start=body.study_start_date if body.role == 'STUDENT' else None,
           study_end=body.study_end_date if body.role == 'STUDENT' else None,
           basis=body.education_basis if body.role == 'STUDENT' else None,
           faculty=(body.faculty or '').strip() or None if body.role == 'STUDENT' else None,
           program=(body.education_program or '').strip() or None if body.role == 'STUDENT' else None,
           course=body.course_number if body.role == 'STUDENT' else None,
           level=body.education_level if body.role == 'STUDENT' else None,
           form=body.study_form if body.role == 'STUDENT' else None,
           group_name=(body.group_name or '').strip() or None if body.role == 'STUDENT' else None,
           status=account_status, benefit=benefit, ticket=ticket,
           placement_group=placement_group, settlement_start=settlement_start,
           settlement_end=settlement_end, settlement_until=settlement_until)
        if body.role == 'STUDENT' and placement_group == 'NONE':
            apply_student_violations(db, oid, login, violations)
        log(db, u, 'ADMIN_CREATED' if body.role == 'ORG_ADMIN' else 'STUDENT_CREATED', 'users', uid,
            details={'login': login, 'student_card_variant': bool(existing)})
        db.commit()
        return {'id': uid, 'student_card_variant': bool(existing), 'status': account_status}
    except HTTPException:
        db.rollback()
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


def revoke_user_sessions(db: Session, user_id: int):
    db.execute(text('UPDATE dorm_booking.auth_sessions SET revoked_at=now() WHERE user_id=:id AND revoked_at IS NULL'),
               {'id':user_id})


def revoke_organization_sessions(db: Session, organization_id: int):
    db.execute(text('''UPDATE dorm_booking.auth_sessions s SET revoked_at=now()
        FROM dorm_booking.users u WHERE u.id=s.user_id AND u.organization_id=:org AND s.revoked_at IS NULL'''),
        {'org':organization_id})


class StudentStatusIn(BaseModel):
    status: str


def change_login_status(db, u, oid, user_ids, status, *, bulk=False):
    """Select ticket rows for input, then expand STUDENT targets by org + case-insensitive login.

    Lock the same logical login as login/card creation before updating rows or
    revoking sessions. The selected card and all other profile data are retained.
    """
    ids=sorted(set(user_ids))
    if not ids or len(ids)>5000 or status not in ('ACTIVE','BLOCKED'):
        fail('Выберите пользователей и допустимый статус',422)
    try:
        selected=rows(db,"""SELECT id,role,status,login FROM dorm_booking.users
          WHERE organization_id=:org AND deleted_at IS NULL AND id=ANY(CAST(:ids AS bigint[])) ORDER BY id""",org=oid,ids=ids)
        if len(selected)!=len(ids) or any(x['role'] not in ('STUDENT','GUEST','ORG_ADMIN') for x in selected):
            fail('Пользователь не найден в вашей организации',422 if bulk else 404)
        logins=sorted({x['login'].casefold() for x in selected if x['role']=='STUDENT'})
        for login in logins:
            db.execute(text('SELECT pg_advisory_xact_lock(hashtext(:org),hashtext(:login))'),{'org':str(oid),'login':login})
        # Serialize the last-administrator check before locking admin rows.
        if any(x['role']=='ORG_ADMIN' for x in selected):
            db.execute(text('SELECT id FROM dorm_booking.organizations WHERE id=:org FOR UPDATE'),{'org':oid})
        targets=rows(db,"""SELECT id,role,status,login FROM dorm_booking.users
          WHERE organization_id=:org AND deleted_at IS NULL AND
           (id=ANY(CAST(:ids AS bigint[])) OR
            (role='STUDENT' AND lower(login)=ANY(CAST(:logins AS text[]))))
          ORDER BY id FOR UPDATE""",org=oid,ids=ids,logins=logins)
        if not set(ids).issubset({x['id'] for x in targets}):
            fail('Пользователь не найден',404)
        target_ids=[x['id'] for x in targets]
        if status=='BLOCKED' and u['id'] in target_ids:
            fail('Нельзя заблокировать собственную учётную запись.',409)
        if status=='BLOCKED':
            selected_active_admins=sum(x['role']=='ORG_ADMIN' and x['status']=='ACTIVE' for x in targets)
            if selected_active_admins:
                active_admins=scalar(db,"""SELECT count(*) FROM dorm_booking.users WHERE organization_id=:org
                    AND role='ORG_ADMIN' AND status='ACTIVE' AND deleted_at IS NULL""",org=oid) or 0
                org_status=scalar(db,'SELECT status FROM dorm_booking.organizations WHERE id=:org',org=oid)
                if org_status=='ACTIVE' and selected_active_admins>=active_admins:
                    fail('Нельзя заблокировать последнего активного администратора организации.',409)
        changed_ids=[x['id'] for x in targets if x['status']!=status and (status=='BLOCKED' or not bulk or x['status']=='BLOCKED' or x['role']=='STUDENT')]
        if changed_ids:
            db.execute(text("""UPDATE dorm_booking.users SET status=:status
                WHERE organization_id=:org AND deleted_at IS NULL AND id=ANY(CAST(:ids AS bigint[]))"""),
                {'status':status,'org':oid,'ids':changed_ids})
        if status=='BLOCKED':
            # Even an idempotent block revokes all outstanding sessions for the
            # login; switching student ticket cannot restore access.
            db.execute(text("""UPDATE dorm_booking.auth_sessions SET revoked_at=now()
                WHERE user_id=ANY(CAST(:ids AS bigint[])) AND revoked_at IS NULL"""),{'ids':target_ids})
        if changed_ids or status=='BLOCKED':
            event=('USERS_BULK_BLOCKED' if status=='BLOCKED' else 'USERS_BULK_UNBLOCKED') if bulk else 'USER_STATUS_CHANGED'
            log(db,u,event,'users',None if bulk else ids[0],status,
                details={'user_ids':target_ids,'changed_ids':changed_ids,'student_logins':logins,'count':len(changed_ids)})
        db.commit()
        return {'ok':True,'count':len(changed_ids),'unchanged':len(target_ids)-len(changed_ids),'affected_ids':target_ids}
    except HTTPException:
        db.rollback()
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


@app.put('/api/admin/users/{user_id}/status')
def admin_user_status(user_id:int, body:StudentStatusIn,
                      db:Session=Depends(db_session),u:dict=Depends(current_user)):
    return change_login_status(db,u,org_admin(u),[user_id],body.status)


class AdminUserEditIn(BaseModel):
    last_name: str = Field(min_length=1, max_length=150)
    first_name: str = Field(min_length=1, max_length=150)
    middle_name: Optional[str] = Field(default=None, max_length=150)
    gender: Optional[str] = None
    citizenship_category: Optional[str] = None
    email: Optional[str] = Field(default=None, max_length=320)
    phone: Optional[str] = Field(default=None, max_length=32)
    education_basis: Optional[str] = None
    study_status: Optional[str] = None
    study_start_date: Optional[date] = None
    study_end_date: Optional[date] = None
    faculty: Optional[str] = Field(default=None, max_length=255)
    education_program: Optional[str] = Field(default=None, max_length=255)
    course_number: Optional[int] = Field(default=None, ge=1, le=20)
    education_level: Optional[str] = None
    study_form: Optional[str] = None
    group_name: Optional[str] = Field(default=None, max_length=100)
    benefit: Optional[str] = None
    student_ticket_number: Optional[str] = Field(default=None, max_length=100)
    allowed_dormitory_group: Optional[str] = None
    violation_1: Optional[int] = Field(default=None, ge=0, le=1, strict=True)
    violation_2: Optional[int] = Field(default=None, ge=0, le=1, strict=True)
    violation_reason: Optional[str] = Field(default=None, max_length=2000)
    settlement_start_date: Optional[date] = None
    settlement_end_date: Optional[date] = None
    settlement_until_study_end: Optional[bool] = None


@app.put('/api/admin/users/{user_id}')
def admin_edit_user(user_id: int, body: AdminUserEditIn,
                    db: Session = Depends(db_session), u: dict = Depends(current_user)):
    oid = org_admin(u)
    target = row(db, """SELECT id,login,role,study_end_date,allowed_dormitory_group,settlement_start_date,settlement_end_date,settlement_until_study_end FROM dorm_booking.users
        WHERE id=:id AND organization_id=:org AND deleted_at IS NULL""", id=user_id, org=oid)
    if not target or target['role'] not in ('STUDENT', 'GUEST', 'ORG_ADMIN'):
        fail('Пользователь не найден', 404)
    if target['role'] == 'STUDENT':
        db.execute(text('SELECT pg_advisory_xact_lock(hashtext(:org),hashtext(:login))'),
                   {'org': str(oid), 'login': str(target['login']).casefold()})

    if not body.last_name.strip() or not body.first_name.strip():
        fail('Фамилия и имя обязательны для заполнения.', 422)
    if body.gender and body.gender not in ('MALE', 'FEMALE'):
        fail('Неверный пол', 422)
    if body.citizenship_category and body.citizenship_category not in ('RUSSIAN', 'FOREIGN'):
        fail('Неверная категория гражданства', 422)
    if target['role'] in ('STUDENT', 'GUEST') and (not body.gender or not body.citizenship_category):
        fail('Для студента и гостя необходимо указать пол и гражданство.', 422)

    common_params = {
        'last_name': body.last_name.strip(),
        'first_name': body.first_name.strip(),
        'middle_name': body.middle_name.strip() if body.middle_name else None,
        'gender': body.gender or None,
        'citizenship': body.citizenship_category or None,
        'email': (body.email or '').strip() or None,
        'phone': (body.phone or '').strip() or None,
        'id': user_id,
        'org': oid,
    }

    if target['role'] != 'STUDENT':
        if any(value is not None for value in (
            body.education_basis, body.study_status, body.study_start_date, body.study_end_date,
            body.faculty, body.education_program, body.course_number, body.education_level,
            body.study_form, body.group_name, body.benefit, body.student_ticket_number,
            body.allowed_dormitory_group, body.settlement_start_date, body.settlement_end_date,
            body.settlement_until_study_end
        )):
            fail('Учебные характеристики и студенческий билет доступны только студентам.', 422)
        try:
            db.execute(text("""UPDATE dorm_booking.users SET
                last_name=:last_name, first_name=:first_name, middle_name=:middle_name,
                gender=:gender, citizenship_category=:citizenship, email=:email, phone=:phone
                WHERE id=:id AND organization_id=:org AND deleted_at IS NULL"""), common_params)
            log(db, u, 'USER_PROFILE_UPDATED', 'users', user_id)
            db.commit()
            return {'ok': True, 'id': user_id}
        except SQLAlchemyError as exc:
            db.rollback()
            raise wrap_db_error(exc)

    valid_study_status = ('STUDYING', 'GRADUATED', 'EXPELLED', 'INACTIVE')
    valid_education_level = ('BACHELOR', 'SPECIALIST', 'MASTER', 'POSTGRADUATE',
                             'RESIDENCY', 'ASSISTANTSHIP', 'SECONDARY_VOCATIONAL')
    valid_study_form = ('FULL_TIME', 'PART_TIME', 'EXTRAMURAL')
    if body.education_basis not in ('BUDGET', 'PAID'):
        fail('Неверная основа обучения', 422)
    if body.study_status not in valid_study_status:
        fail('Неверный статус обучения', 422)
    if body.education_level and body.education_level not in valid_education_level:
        fail('Неверный уровень образования', 422)
    if body.study_form and body.study_form not in valid_study_form:
        fail('Неверная форма обучения', 422)
    if body.study_start_date and body.study_end_date and body.study_end_date < body.study_start_date:
        fail('Дата окончания обучения не может быть раньше даты начала', 422)
    if body.education_basis == 'BUDGET' and not body.study_end_date and budget_study_end_required(db, oid):
        fail('Для бюджетников этой организации дата окончания обучения обязательна: '
             'в настройках включено «Для бюджетников требовать размещение до окончания обучения».', 422)
    try:
        benefit, ticket = validate_student_details(body.benefit, body.student_ticket_number)
        placement_fields = {'allowed_dormitory_group','settlement_start_date','settlement_end_date','settlement_until_study_end'}
        if student_dormitory_assignment_required(db, oid) or (placement_fields & body.model_fields_set):
            placement_group, settlement_start, settlement_end, settlement_until = validate_student_settlement_fields(
                body.allowed_dormitory_group if 'allowed_dormitory_group' in body.model_fields_set else target.get('allowed_dormitory_group'),
                body.settlement_start_date if 'settlement_start_date' in body.model_fields_set else target.get('settlement_start_date'),
                body.settlement_end_date if 'settlement_end_date' in body.model_fields_set else target.get('settlement_end_date'),
                body.settlement_until_study_end if 'settlement_until_study_end' in body.model_fields_set else target.get('settlement_until_study_end'),
                body.study_end_date if 'study_end_date' in body.model_fields_set else target.get('study_end_date'))
        else:
            placement_group, settlement_start, settlement_end, settlement_until = (
                target.get('allowed_dormitory_group'), target.get('settlement_start_date'),
                target.get('settlement_end_date'), bool(target.get('settlement_until_study_end')))
    except ValueError as exc:
        fail(str(exc), 422)

    violation_fields = {'violation_1','violation_2','violation_reason'}
    violations = None
    if (violation_fields & body.model_fields_set) or (placement_group == 'NONE' and placement_fields & body.model_fields_set):
        try:
            violations = normalize_violations(body.violation_1, body.violation_2, body.violation_reason,
                                              required=placement_group == 'NONE')
        except ValueError as exc:
            fail(str(exc),422)
    variants = scalar(db, """SELECT count(*) FROM dorm_booking.users
        WHERE organization_id=:org AND lower(login)=lower(:login)
          AND role='STUDENT' AND deleted_at IS NULL AND id<>:id""",
        org=oid, login=target['login'], id=user_id) or 0
    if variants and not ticket:
        fail('Для логина с несколькими студенческими билетами номер билета обязателен.', 422)
    if ticket:
        duplicate = row(db, """SELECT id FROM dorm_booking.users
            WHERE organization_id=:org AND role='STUDENT' AND deleted_at IS NULL
              AND id<>:id AND lower(btrim(student_ticket_number))=lower(btrim(:ticket))
            LIMIT 1""", org=oid, id=user_id, ticket=ticket)
        if duplicate:
            fail('Такой номер студенческого билета уже используется другой записью.', 409)

    try:
        # Keep shared identity fields identical across every ticket variant for this login.
        # The transaction-local GUC is recognized only by the student-variant trigger.
        db.execute(text("SELECT set_config('dorm_booking.student_group_profile_update','on',true)"))
        db.execute(text("""UPDATE dorm_booking.users SET
            last_name=:last_name, first_name=:first_name, middle_name=:middle_name,
            gender=:gender, citizenship_category=:citizenship, email=:email, phone=:phone
            WHERE organization_id=:org AND lower(login)=lower(:login)
              AND role='STUDENT' AND deleted_at IS NULL"""),
            {**common_params, 'login': target['login']})
        db.execute(text("""UPDATE dorm_booking.users SET
            education_basis=:basis, study_status=:study_status,
            study_start_date=:study_start, study_end_date=:study_end,
            faculty=:faculty, education_program=:program, course_number=:course,
            education_level=:level, study_form=:study_form, group_name=:group_name,
            benefit=:benefit, student_ticket_number=:ticket,
            allowed_dormitory_group=:placement_group,settlement_start_date=:settlement_start,
            settlement_end_date=:settlement_end,settlement_until_study_end=:settlement_until
            WHERE id=:id AND organization_id=:org AND role='STUDENT' AND deleted_at IS NULL"""),
            {'basis': body.education_basis, 'study_status': body.study_status,
             'study_start': body.study_start_date, 'study_end': body.study_end_date,
             'faculty': (body.faculty or '').strip() or None,
             'program': (body.education_program or '').strip() or None,
             'course': body.course_number, 'level': body.education_level or None,
             'study_form': body.study_form or None,
             'group_name': (body.group_name or '').strip() or None,
             'benefit': benefit, 'ticket': ticket,
             'placement_group': placement_group, 'settlement_start': settlement_start,
             'settlement_end': settlement_end, 'settlement_until': settlement_until,
             'id': user_id, 'org': oid})
        if placement_fields & body.model_fields_set or violation_fields & body.model_fields_set or placement_group == 'NONE':
            apply_student_violations(db, oid, target['login'], violations)
        log(db, u, 'STUDENT_PROFILE_UPDATED', 'users', user_id,
            details={'student_ticket_number': ticket, 'student_login': target['login']})
        db.commit()
        return {'ok': True, 'id': user_id}
    except HTTPException:
        db.rollback()
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


class BulkUserBlockIn(BaseModel):
    user_ids: list[int] = Field(min_length=1, max_length=5000)


@app.post('/api/admin/users/bulk-block')
def admin_bulk_block_users(body:BulkUserBlockIn,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    return change_login_status(db,u,org_admin(u),body.user_ids,'BLOCKED',bulk=True)


@app.post('/api/admin/users/bulk-unblock')
def admin_bulk_unblock_users(body:BulkUserBlockIn,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    return change_login_status(db,u,org_admin(u),body.user_ids,'ACTIVE',bulk=True)


def _excel_date_value(value):
    """Read DD.MM.YYYY, real Excel dates and legacy ISO strings without ambiguous parsing."""
    from datetime import datetime as _datetime, date as _date
    from openpyxl.utils.datetime import from_excel
    if value is None or str(value).strip() == '':
        return None
    if isinstance(value, _datetime):
        return value.date()
    if isinstance(value, _date):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if value != int(value) or value < 1:
            raise ValueError('должна быть календарной датой')
        result = from_excel(value)
        if not isinstance(result, (_datetime, _date)):
            raise ValueError('числовая дата Excel некорректна')
        return result.date() if isinstance(result, _datetime) else result
    value = str(value).strip()
    try:
        if re.fullmatch(r'\d{2}\.\d{2}\.\d{4}', value):
            return _datetime.strptime(value, '%d.%m.%Y').date()
        # Retain compatibility with previously generated templates.
        if re.fullmatch(r'\d{4}-\d{2}-\d{2}', value):
            return _date.fromisoformat(value)
    except (ValueError, OverflowError) as exc:
        raise ValueError('некорректная календарная дата, используйте ДД.ММ.ГГГГ') from exc
    raise ValueError('укажите дату ДД.ММ.ГГГГ или ячейку Excel с датой')


def _excel_headers(values, required, translations=None):
    translations = {k.casefold(): v for k,v in (translations or {}).items()}
    names = [translations.get(str(v or '').strip().casefold(), str(v or '').strip().lower()) for v in values]
    if len(names) != len(set(x for x in names if x)) + names.count(''):
        raise ValueError('Повторяются названия столбцов')
    missing = sorted(required.difference(names))
    if missing:
        raise ValueError('Не хватает обязательных столбцов: ' + ', '.join(missing))
    return names


def validate_xlsx_container(raw: bytes):
    """Reject malformed or highly-compressed XLSX archives before XML parsing."""
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            members = archive.infolist()
            if len(members) > 2000:
                raise ValueError('В Excel-файле слишком много внутренних элементов')
            total = sum(item.file_size for item in members if not item.is_dir())
            if total > 64 * 1024 * 1024:
                raise ValueError('Распакованный размер Excel-файла превышает 64 МБ')
            for item in members:
                if item.is_dir():
                    continue
                if item.file_size > 32 * 1024 * 1024 or (
                    item.file_size > 1024 * 1024 and item.file_size / max(item.compress_size, 1) > 150
                ):
                    raise ValueError('В Excel-файле обнаружен подозрительно сжатый или слишком большой элемент')
            names = set(archive.namelist())
            if '[Content_Types].xml' not in names or 'xl/workbook.xml' not in names:
                raise ValueError('Файл не является корректной книгой XLSX')
    except (zipfile.BadZipFile, OSError, RuntimeError):
        raise ValueError('Файл не является корректным архивом XLSX') from None


def _read_bed_import_sheet(sheet):
    """Read both the legacy one-row bed template and the grouped export header.

    In the grouped export, row 1 contains a merged ``Тариф`` heading, row 2
    contains tariff numbers, and the remaining column names are vertically
    merged across rows 1–2. A tariff matrix is converted back to the legacy
    comma-separated ``tariff_numbers`` field so the existing import validation
    and assignment rules remain unchanged.
    """
    iterator = iter(sheet.values)
    first_row = next(iterator, ())
    second_row = next(iterator, ())
    normalized = [str(value or '').strip().casefold() for value in first_row]
    tariff_start = next((index for index, value in enumerate(normalized) if value == 'тариф'), None)
    if tariff_start is None:
        candidate = next((index for index, value in enumerate(normalized) if value == 'номера тарифов'), None)
        if candidate is not None:
            candidate_end = next((index for index in range(candidate + 1, len(first_row))
                                  if str(first_row[index] or '').strip()), len(first_row))
            tariff_positions = set(range(candidate, candidate_end))
            static_cells_empty = all(
                index in tariff_positions or index >= len(second_row)
                or second_row[index] is None or str(second_row[index]).strip() == ''
                for index in range(len(first_row))
            )
            if static_cells_empty:
                tariff_start = candidate

    if tariff_start is None:
        columns = _excel_headers(first_row, {'bed_number'}, BED_IMPORT_HEADERS)

        def legacy_rows():
            yield second_row
            yield from iterator

        raw_rows = [(row_number, dict(zip(columns, values)))
                    for row_number, values in enumerate(legacy_rows(), 2)
                    if any(value is not None and str(value).strip() for value in values)]
        return columns, raw_rows

    tariff_end = next((index for index in range(tariff_start + 1, len(first_row))
                       if str(first_row[index] or '').strip()), len(first_row))
    tariff_positions = list(range(tariff_start, tariff_end))
    tariff_numbers = []
    for position in tariff_positions:
        if position >= len(second_row):
            raise ValueError('Не удалось прочитать номера тарифов во второй строке заголовка')
        tariff_numbers.append(_excel_int(second_row[position], 'Номер тарифа', required=True))
    if len(set(tariff_numbers)) != len(tariff_numbers):
        raise ValueError('Во второй строке заголовка повторяются номера тарифов')

    tariff_position_set = set(tariff_positions)
    static_positions = [index for index in range(len(first_row)) if index not in tariff_position_set]
    columns = _excel_headers([first_row[index] for index in static_positions],
                             {'bed_number'}, BED_IMPORT_HEADERS)
    if 'tariff_numbers' in columns:
        raise ValueError('Укажите тарифы либо отдельными номерами в матрице, либо в столбце «Номера тарифов», но не одновременно')
    columns.append('tariff_numbers')

    raw_rows = []
    for row_number, values in enumerate(iterator, 3):
        if not any(value is not None and str(value).strip() for value in values):
            continue
        record = {
            column: (values[position] if position < len(values) else None)
            for column, position in zip(columns[:-1], static_positions)
        }
        selected_tariffs = []
        for position, tariff_number in zip(tariff_positions, tariff_numbers):
            value = values[position] if position < len(values) else None
            raw_value = str(value).strip() if value is not None else ''
            if raw_value in ('', '0', '0.0'):
                continue
            if raw_value not in ('1', '1.0'):
                raise ValueError(f'Строка {row_number}, тариф №{tariff_number}: используйте только 1 или 0')
            selected_tariffs.append(str(tariff_number))
        record['tariff_numbers'] = ', '.join(selected_tariffs)
        raw_rows.append((row_number, record))
    return columns, raw_rows


@app.post('/api/admin/users/import')
async def import_users(file: UploadFile=File(...), db: Session=Depends(db_session), u: dict=Depends(current_user)):
    """Atomic import of student-card profiles. One login may have several unique tickets."""
    oid = org_admin(u)
    if not file.filename or not file.filename.lower().endswith('.xlsx'):
        fail('Загрузите файл Excel (.xlsx)')
    raw = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        fail('Файл превышает ограничение загрузки', 413)
    from openpyxl import load_workbook
    required = {'login', 'password', 'last_name', 'first_name', 'gender',
                'citizenship_category', 'education_basis', 'study_status'}
    try:
        validate_xlsx_container(raw)
        book = load_workbook(io.BytesIO(raw), read_only=True, data_only=True)
        try:
            sheet = book['Студенты'] if 'Студенты' in book.sheetnames else book.active
            it = sheet.values
            headers = _excel_headers(next(it, ()), required, STUDENT_IMPORT_HEADERS)
            records = [(n, dict(zip(headers, values))) for n, values in enumerate(it, 2)
                       if any(value is not None and str(value).strip() for value in values)]
        finally:
            book.close()
    except ValueError as exc:
        return {'ok': False, 'imported': 0, 'total': 0, 'total_errors': 1,
                'errors': [{'row': 1, 'error': str(exc)}]}
    except Exception:
        fail('Не удалось прочитать Excel. Проверьте формат XLSX и названия столбцов')
    if len(records) > MAX_IMPORT_ROWS:
        fail(f'Превышен лимит строк: {MAX_IMPORT_ROWS}')
    if not records:
        return {'ok': False, 'imported': 0, 'total': 0, 'total_errors': 1,
                'errors': [{'row': 2, 'error': 'Файл не содержит строк студентов'}]}

    valid = {
        'gender': ('MALE', 'FEMALE'),
        'citizenship_category': ('RUSSIAN', 'FOREIGN'),
        'education_basis': ('BUDGET', 'PAID'),
        'study_status': ('STUDYING', 'GRADUATED', 'EXPELLED', 'INACTIVE'),
        'education_level': ('BACHELOR', 'SPECIALIST', 'MASTER', 'POSTGRADUATE', 'RESIDENCY', 'ASSISTANTSHIP', 'SECONDARY_VOCATIONAL'),
        'study_form': ('FULL_TIME', 'PART_TIME', 'EXTRAMURAL'),
    }
    labels = {
        'gender': IMPORT_GENDER_VALUES,
        'citizenship_category': {'РОССИЯ':'RUSSIAN','РФ':'RUSSIAN','РОССИЙСКОЕ':'RUSSIAN',
            'ИНОСТРАННОЕ':'FOREIGN','ИНОСТРАННОЕ ГРАЖДАНСТВО':'FOREIGN','RUSSIAN':'RUSSIAN','FOREIGN':'FOREIGN'},
        'education_basis': {'БЮДЖЕТ':'BUDGET','БЮДЖЕТНАЯ':'BUDGET','ПЛАТНОЕ':'PAID',
            'ПЛАТНАЯ':'PAID','ПЛАТНАЯ ОСНОВА':'PAID','BUDGET':'BUDGET','PAID':'PAID'},
        'study_status': {'ОБУЧАЕТСЯ':'STUDYING','УЧИТСЯ':'STUDYING','ЗАВЕРШИЛ ОБУЧЕНИЕ':'GRADUATED',
            'ВЫПУСКНИК':'GRADUATED','ОТЧИСЛЕН':'EXPELLED','НЕ ОБУЧАЕТСЯ':'INACTIVE',
            'STUDYING':'STUDYING','GRADUATED':'GRADUATED','EXPELLED':'EXPELLED','INACTIVE':'INACTIVE'},
        'education_level': {'БАКАЛАВРИАТ':'BACHELOR','СПЕЦИАЛИТЕТ':'SPECIALIST','МАГИСТРАТУРА':'MASTER',
            'АСПИРАНТУРА':'POSTGRADUATE','ОРДИНАТУРА':'RESIDENCY','АССИСТЕНТУРА-СТАЖИРОВКА':'ASSISTANTSHIP',
            'СРЕДНЕЕ ПРОФЕССИОНАЛЬНОЕ':'SECONDARY_VOCATIONAL'},
        'study_form': {'ОЧНАЯ':'FULL_TIME','ОЧНО-ЗАОЧНАЯ':'PART_TIME','ЗАОЧНАЯ':'EXTRAMURAL'},
    }
    available_references = {item['code']: item['values'] for item in reference_options(db)}
    for dictionary in ('gender', 'citizenship_category', 'education_basis', 'study_status'):
        labels[dictionary].update({item['label'].strip().upper(): item['code']
                                   for item in available_references[dictionary]})
    russian_options = {
        dictionary: ', '.join(option['label'] for option in available_references[dictionary]
                              if option['code'] in allowed)
        for dictionary, allowed in valid.items() if dictionary in available_references
    }
    russian_options.update({
        'education_level': 'Бакалавриат, Специалитет, Магистратура, Аспирантура, Ординатура, Ассистентура-стажировка, Среднее профессиональное',
        'study_form': 'Очная, Очно-заочная, Заочная',
    })

    errors = []
    prepared = []
    groups = {}
    require_budget_end = budget_study_end_required(db, oid)
    for number, rec in records:
        values = {key: str(value).strip() if value is not None else '' for key, value in rec.items()}
        problems = []
        for field in ('login', 'password', 'last_name', 'first_name'):
            if not values.get(field):
                problems.append(f'{field}: обязательное поле не заполнено')
        if values.get('password') and not 12 <= len(values['password']) <= 128:
            problems.append('password: используйте от 12 до 128 символов')
        for field, limit in {'login':160,'last_name':150,'first_name':150,'middle_name':150,
                             'faculty':255,'education_program':255,'group_name':100}.items():
            if values.get(field) and len(values[field]) > limit:
                problems.append(f'{field}: максимальная длина {limit} символов')

        for field, options in valid.items():
            raw_value = values.get(field, '')
            if not raw_value and field in ('education_level', 'study_form'):
                values[field] = None
                continue
            value = _excel_choice(raw_value, labels.get(field, {}))
            if value not in options:
                problems.append(f'{field}: значение «{raw_value}» недопустимо; варианты: {russian_options.get(field, ", ".join(options))}')
            values[field] = value

        login = values.get('login', '').strip()
        login_key = login.casefold()
        date_end = date_start = None
        try:
            date_end = _excel_date_value(rec.get('study_end_date'))
        except (ValueError, OverflowError) as exc:
            problems.append(f'study_end_date: {exc}')
        try:
            date_start = _excel_date_value(rec.get('study_start_date'))
        except (ValueError, OverflowError) as exc:
            problems.append(f'study_start_date: {exc}')
        if date_start and date_end and date_end < date_start:
            problems.append('Дата окончания обучения раньше даты начала (study_end_date / study_start_date)')
        if require_budget_end and values.get('education_basis') == 'BUDGET' and date_end is None:
            problems.append('study_end_date: обязательна дата окончания обучения для бюджетников в соответствии с правилами организации')

        course = None
        raw_course = values.get('course_number', '')
        if raw_course:
            try:
                numeric = float(raw_course.replace(',', '.'))
                if not numeric.is_integer() or not 1 <= int(numeric) <= 20:
                    raise ValueError()
                course = int(numeric)
            except (ValueError, OverflowError):
                problems.append('course_number: укажите целое число от 1 до 20')
        try:
            benefit, ticket = validate_student_details(values.get('benefit'), values.get('student_ticket_number'))
        except ValueError as exc:
            problems.append(str(exc))
            benefit = ticket = None
        if problems:
            errors.append({'row': number, 'error': '; '.join(problems)})
            continue

        profile = {
            'row': number, 'login': login, 'login_key': login_key, 'password': values['password'],
            'last_name': values['last_name'], 'first_name': values['first_name'],
            'middle_name': values.get('middle_name') or None, 'gender': values['gender'],
            'citizenship_category': values['citizenship_category'], 'education_basis': values['education_basis'],
            'study_status': values['study_status'], 'study_start_date': date_start, 'study_end_date': date_end,
            'benefit': benefit, 'student_ticket_number': ticket,
            'faculty': values.get('faculty') or None, 'education_program': values.get('education_program') or None,
            'course_number': course, 'education_level': values.get('education_level'),
            'study_form': values.get('study_form'), 'group_name': values.get('group_name') or None,
        }
        groups.setdefault(login_key, []).append(profile)
        prepared.append(profile)

    if errors:
        return {'ok': False, 'errors': errors[:100], 'total_errors': len(errors),
                'total': len(records), 'imported': 0}

    # Lock every normalized login before checking existing rows and inserting variants.
    for login_key in sorted(groups):
        db.execute(text('SELECT pg_advisory_xact_lock(hashtext(:org),hashtext(:login))'),
                   {'org': str(oid), 'login': login_key})
    existing_by_login = {}
    for login_key, profiles in groups.items():
        login = profiles[0]['login']
        existing_by_login[login_key] = rows(db, '''SELECT id,login,role,password_hash,last_name,first_name,
            middle_name,gender,citizenship_category,student_ticket_number,status,deleted_at
            FROM dorm_booking.users WHERE organization_id=:org AND lower(login)=lower(:login)
            ORDER BY id FOR UPDATE''', org=oid, login=login)

    existing_tickets = {str(item['student_ticket_number']).strip().casefold(): item['login']
        for item in rows(db, '''SELECT student_ticket_number,login FROM dorm_booking.users
            WHERE organization_id=:org AND role='STUDENT' AND deleted_at IS NULL
              AND nullif(btrim(student_ticket_number),'') IS NOT NULL''', org=oid)}

    file_ticket_owners = {}
    for login_key, profiles in groups.items():
        first = profiles[0]
        identity = (first['last_name'].strip().casefold(), first['first_name'].strip().casefold(),
                    (first['middle_name'] or '').strip().casefold(), first['gender'], first['citizenship_category'])
        if len(profiles) > 1:
            if any(not profile['student_ticket_number'] for profile in profiles):
                for profile in profiles:
                    errors.append({'row': profile['row'], 'error': 'Для каждого студенческого билета при повторяющемся логине укажите уникальный номер билета.'})
            if any((profile['last_name'].strip().casefold(), profile['first_name'].strip().casefold(),
                    (profile['middle_name'] or '').strip().casefold(), profile['gender'],
                    profile['citizenship_category']) != identity for profile in profiles):
                for profile in profiles:
                    errors.append({'row': profile['row'], 'error': 'Для одного логина ФИО, пол и гражданство должны совпадать во всех строках.'})
            if any(profile['password'] != first['password'] for profile in profiles):
                for profile in profiles:
                    errors.append({'row': profile['row'], 'error': 'Для одного логина укажите одинаковый пароль во всех строках.'})
        for profile in profiles:
            ticket = profile['student_ticket_number']
            if ticket:
                key = ticket.casefold()
                if key in file_ticket_owners:
                    errors.append({'row': profile['row'], 'error': f'Номер студенческого билета повторяется в файле (строка {file_ticket_owners[key][0]}).'})
                else:
                    file_ticket_owners[key] = (profile['row'], login_key)
                if key in existing_tickets:
                    errors.append({'row': profile['row'], 'error': f'Номер студенческого билета уже зарегистрирован у логина «{existing_tickets[key]}».'})

        existing = existing_by_login[login_key]
        if existing:
            if any(item['role'] != 'STUDENT' for item in existing):
                for profile in profiles:
                    errors.append({'row': profile['row'], 'error': 'Логин уже используется не студенческой учётной записью.'})
                continue
            if any(item.get('deleted_at') for item in existing):
                for profile in profiles:
                    errors.append({'row': profile['row'], 'error': 'Логин принадлежит удалённой учётной записи.'})
                continue
            existing_identity = {(str(item.get('last_name') or '').strip().casefold(),
                                  str(item.get('first_name') or '').strip().casefold(),
                                  str(item.get('middle_name') or '').strip().casefold(),
                                  item.get('gender'), item.get('citizenship_category')) for item in existing}
            if existing_identity != {identity}:
                for profile in profiles:
                    errors.append({'row': profile['row'], 'error': 'ФИО, пол и гражданство должны совпадать с существующими строками этого логина.'})
            if any(not profile['student_ticket_number'] for profile in profiles):
                for profile in profiles:
                    errors.append({'row': profile['row'], 'error': 'Для добавления билета к существующему логину укажите номер студенческого билета.'})
            if any(not verify_hash(profile['password'], existing[0]['password_hash']) for profile in profiles):
                for profile in profiles:
                    errors.append({'row': profile['row'], 'error': 'Для существующего логина используйте прежний пароль.'})
            existing_statuses = {item['status'] for item in existing}
            if 'BLOCKED' in existing_statuses or not (existing_statuses & {'ACTIVE', 'PENDING'}):
                for profile in profiles:
                    errors.append({'row': profile['row'], 'error': 'Логин заблокирован или недоступен. Сначала разблокируйте студента.'})
            existing_ticket_set = {str(item['student_ticket_number']).strip().casefold()
                                   for item in existing if item.get('student_ticket_number')}
            for profile in profiles:
                if profile['student_ticket_number'] and profile['student_ticket_number'].casefold() in existing_ticket_set:
                    errors.append({'row': profile['row'], 'error': 'Этот номер студенческого билета уже есть у данного логина.'})

    if errors:
        db.rollback()
        return {'ok': False, 'errors': errors[:100], 'total_errors': len(errors),
                'total': len(records), 'imported': 0}

    try:
        imported = 0
        for login_key, profiles in groups.items():
            existing = existing_by_login[login_key]
            password_hash = existing[0]['password_hash'] if existing else make_hash(profiles[0]['password'])
            if existing and any(item['status'] == 'ACTIVE' for item in existing):
                account_status = 'ACTIVE'
            else:
                account_status = 'PENDING'
            for profile in profiles:
                db.execute(text('''INSERT INTO dorm_booking.users
                  (organization_id,login,password_hash,last_name,first_name,middle_name,gender,
                   citizenship_category,role,status,education_basis,study_status,study_start_date,study_end_date,
                   benefit,student_ticket_number,faculty,education_program,course_number,education_level,study_form,group_name)
                  VALUES (:org,:login,:pwd,:last,:first,:middle,:gender,:cit,'STUDENT',:status,:basis,:study,
                   :study_start,:study_end,:benefit,:ticket,:faculty,:program,:course,:level,:form,:group_name)'''), {
                    'org': oid, 'login': profile['login'], 'pwd': password_hash,
                    'last': profile['last_name'], 'first': profile['first_name'], 'middle': profile['middle_name'],
                    'gender': profile['gender'], 'cit': profile['citizenship_category'], 'status': account_status,
                    'basis': profile['education_basis'], 'study': profile['study_status'],
                    'study_start': profile['study_start_date'], 'study_end': profile['study_end_date'],
                    'benefit': profile['benefit'], 'ticket': profile['student_ticket_number'],
                    'faculty': profile['faculty'], 'program': profile['education_program'],
                    'course': profile['course_number'], 'level': profile['education_level'],
                    'form': profile['study_form'], 'group_name': profile['group_name'],
                })
                imported += 1
        log(db, u, 'IMPORT_USERS', 'users', None, 'Импортированы студенческие билеты',
            {'rows_total': len(records), 'rows_success': imported,
             'login_groups': len(groups), 'additional_card_groups': sum(1 for x in groups.values() if len(x) > 1)})
        db.commit()
        return {'ok': True, 'imported': imported, 'total': len(records), 'errors': []}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


def _read_student_xlsx_records(raw: bytes, required: set[str], translations: dict, preferred_sheet: str):
    from openpyxl import load_workbook
    validate_xlsx_container(raw)
    book = load_workbook(io.BytesIO(raw), read_only=True, data_only=True)
    try:
        sheet = book[preferred_sheet] if preferred_sheet in book.sheetnames else book.active
        iterator = sheet.values
        headers = _excel_headers(next(iterator, ()), required, translations)
        return [(number, dict(zip(headers, values))) for number, values in enumerate(iterator, 2)
                if any(value is not None and str(value).strip() for value in values)]
    finally:
        book.close()


def _student_import_reference_maps(db: Session):
    available = {item['code']: item['values'] for item in reference_options(db)}
    labels = {
        'gender': IMPORT_GENDER_VALUES,
        'citizenship_category': {'РОССИЯ':'RUSSIAN','РФ':'RUSSIAN','РОССИЙСКОЕ':'RUSSIAN',
            'ИНОСТРАННОЕ':'FOREIGN','ИНОСТРАННОЕ ГРАЖДАНСТВО':'FOREIGN','RUSSIAN':'RUSSIAN','FOREIGN':'FOREIGN'},
        'education_basis': {'БЮДЖЕТ':'BUDGET','БЮДЖЕТНАЯ':'BUDGET','ПЛАТНОЕ':'PAID',
            'ПЛАТНАЯ':'PAID','ПЛАТНАЯ ОСНОВА':'PAID','BUDGET':'BUDGET','PAID':'PAID'},
        'study_status': {'ОБУЧАЕТСЯ':'STUDYING','УЧИТСЯ':'STUDYING','ЗАВЕРШИЛ ОБУЧЕНИЕ':'GRADUATED',
            'ВЫПУСКНИК':'GRADUATED','ОТЧИСЛЕН':'EXPELLED','НЕ ОБУЧАЕТСЯ':'INACTIVE',
            'STUDYING':'STUDYING','GRADUATED':'GRADUATED','EXPELLED':'EXPELLED','INACTIVE':'INACTIVE'},
        'education_level': {'БАКАЛАВРИАТ':'BACHELOR','СПЕЦИАЛИТЕТ':'SPECIALIST','МАГИСТРАТУРА':'MASTER',
            'АСПИРАНТУРА':'POSTGRADUATE','ОРДИНАТУРА':'RESIDENCY','АССИСТЕНТУРА-СТАЖИРОВКА':'ASSISTANTSHIP',
            'СРЕДНЕЕ ПРОФЕССИОНАЛЬНОЕ':'SECONDARY_VOCATIONAL'},
        'study_form': {'ОЧНАЯ':'FULL_TIME','ОЧНО-ЗАОЧНАЯ':'PART_TIME','ЗАОЧНАЯ':'EXTRAMURAL'},
    }
    for dictionary in ('gender', 'citizenship_category', 'education_basis', 'study_status'):
        labels[dictionary].update({item['label'].strip().upper(): item['code'] for item in available[dictionary]})
    return available, labels


def _normalize_settlement_group(value):
    raw = str(value or '').strip()
    if not raw:
        return None
    compact = re.sub(r'\s+', ' ', raw.upper().replace('Ё', 'Е')).strip()
    if compact in ('×', 'X', 'Х', '✕', 'NONE', 'НЕТ', 'НЕЛЬЗЯ', 'ЗАПРЕЩЕНО', 'НЕТ ДОСТУПНЫХ ОБЩЕЖИТИЙ'):
        return 'NONE'
    aliases = {
        'VO_DORM6_PETERHOF': 'VO_DORM6_PETERHOF',
        'ВО + ОБЩ. №6 + ПЕТЕРГОФ': 'VO_DORM6_PETERHOF',
        'ВО + ОБЩ №6 + ПЕТЕРГОФ': 'VO_DORM6_PETERHOF',
        'ВО + ОБЩЕЖИТИЕ №6 + ПЕТЕРГОФ': 'VO_DORM6_PETERHOF',
        'PETERHOF': 'PETERHOF', 'ПЕТЕРГОФ': 'PETERHOF',
        'DORM11_PETERHOF': 'DORM11_PETERHOF',
        'ОБЩ. №11 + ПЕТЕРГОФ': 'DORM11_PETERHOF',
        'ОБЩ №11 + ПЕТЕРГОФ': 'DORM11_PETERHOF',
        'ОБЩЕЖИТИЕ №11 + ПЕТЕРГОФ': 'DORM11_PETERHOF',
    }
    if compact in aliases:
        return aliases[compact]
    raise ValueError('выберите «ВО + Общ. №6 + Петергоф», «Петергоф», «Общ. №11 + Петергоф», «×» или оставьте пустым')


@app.post('/api/admin/users/import-update')
async def import_student_updates(file: UploadFile=File(...), db: Session=Depends(db_session), u: dict=Depends(current_user)):
    # Update existing student-card rows by the composite key login + student ticket.
    oid = org_admin(u)
    if not file.filename or not file.filename.lower().endswith('.xlsx'):
        fail('Загрузите файл Excel (.xlsx)')
    raw = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        fail('Файл превышает ограничение загрузки', 413)
    required = {'login','student_ticket_number','last_name','first_name','gender','citizenship_category','education_basis','study_status'}
    try:
        records = _read_student_xlsx_records(raw, required, STUDENT_UPDATE_IMPORT_HEADERS, 'Обновление пользователей')
    except ValueError as exc:
        return {'ok':False,'imported':0,'total':0,'total_errors':1,'errors':[{'row':1,'error':str(exc)}]}
    except Exception:
        fail('Не удалось прочитать Excel. Проверьте формат XLSX и названия столбцов')
    if len(records) > MAX_IMPORT_ROWS:
        fail(f'Превышен лимит строк: {MAX_IMPORT_ROWS}')
    if not records:
        return {'ok':False,'imported':0,'total':0,'total_errors':1,'errors':[{'row':2,'error':'Файл не содержит строк для обновления'}]}

    available, labels = _student_import_reference_maps(db)
    valid = {
        'gender':('MALE','FEMALE'), 'citizenship_category':('RUSSIAN','FOREIGN'),
        'education_basis':('BUDGET','PAID'), 'study_status':('STUDYING','GRADUATED','EXPELLED','INACTIVE'),
        'education_level':('BACHELOR','SPECIALIST','MASTER','POSTGRADUATE','RESIDENCY','ASSISTANTSHIP','SECONDARY_VOCATIONAL'),
        'study_form':('FULL_TIME','PART_TIME','EXTRAMURAL'),
    }
    errors=[]; prepared=[]; groups={}; require_budget_end=budget_study_end_required(db,oid)
    for number, rec in records:
        values={key:str(value).strip() if value is not None else '' for key,value in rec.items()}
        problems=[]
        for field in ('login','student_ticket_number','last_name','first_name'):
            if not values.get(field): problems.append(f'{field}: обязательное поле не заполнено')
        for field,limit in {'login':160,'student_ticket_number':100,'last_name':150,'first_name':150,'middle_name':150,'faculty':255,'education_program':255,'group_name':100}.items():
            if values.get(field) and len(values[field])>limit: problems.append(f'{field}: максимальная длина {limit} символов')
        for field, options in valid.items():
            raw_value=values.get(field,'')
            if not raw_value and field in ('education_level','study_form'):
                values[field]=None; continue
            value=_excel_choice(raw_value,labels.get(field,{}))
            if value not in options: problems.append(f'{field}: недопустимое значение «{raw_value}»')
            values[field]=value
        start=end=None
        try: start=_excel_date_value(rec.get('study_start_date'))
        except (ValueError,OverflowError) as exc: problems.append(f'study_start_date: {exc}')
        try: end=_excel_date_value(rec.get('study_end_date'))
        except (ValueError,OverflowError) as exc: problems.append(f'study_end_date: {exc}')
        if start and end and end<start: problems.append('Дата окончания обучения раньше даты начала обучения')
        if require_budget_end and values.get('education_basis')=='BUDGET' and end is None:
            problems.append('Для бюджетника обязательна дата окончания обучения по правилам организации')
        course=None
        if values.get('course_number'):
            try:
                numeric=float(values['course_number'].replace(',','.'))
                if not numeric.is_integer() or not 1<=int(numeric)<=20: raise ValueError()
                course=int(numeric)
            except (ValueError,OverflowError): problems.append('course_number: укажите целое число от 1 до 20')
        try: benefit,ticket=validate_student_details(values.get('benefit'),values.get('student_ticket_number'))
        except ValueError as exc: problems.append(str(exc)); benefit=ticket=None
        if problems:
            errors.append({'row':number,'error':'; '.join(problems)}); continue
        login=values['login'].strip(); key=login.casefold(); ticket_key=ticket.casefold()
        profile={'row':number,'login':login,'login_key':key,'ticket':ticket,'ticket_key':ticket_key,
            'last_name':values['last_name'],'first_name':values['first_name'],'middle_name':values.get('middle_name') or None,
            'gender':values['gender'],'citizenship_category':values['citizenship_category'],
            'education_basis':values['education_basis'],'study_status':values['study_status'],
            'study_start_date':start,'study_end_date':end,'benefit':benefit,
            'faculty':values.get('faculty') or None,'education_program':values.get('education_program') or None,
            'course_number':course,'education_level':values.get('education_level'),
            'study_form':values.get('study_form'),'group_name':values.get('group_name') or None}
        groups.setdefault(key,[]).append(profile); prepared.append(profile)
    if errors:
        return {'ok':False,'errors':errors[:100],'total_errors':len(errors),'total':len(records),'imported':0}

    for key in sorted(groups):
        db.execute(text('SELECT pg_advisory_xact_lock(hashtext(:org),hashtext(:login))'),{'org':str(oid),'login':key})
    seen_keys=set()
    for key, profiles in groups.items():
        first=profiles[0]
        shared=(first['last_name'].casefold(),first['first_name'].casefold(),(first['middle_name'] or '').casefold(),first['gender'],first['citizenship_category'])
        if any((p['last_name'].casefold(),p['first_name'].casefold(),(p['middle_name'] or '').casefold(),p['gender'],p['citizenship_category'])!=shared for p in profiles):
            for p in profiles: errors.append({'row':p['row'],'error':'ФИО, пол и гражданство должны совпадать во всех строках одного логина'})
        for profile in profiles:
            keypair=(key,profile['ticket_key'])
            if keypair in seen_keys: errors.append({'row':profile['row'],'error':'Повторяется пара логин + номер студенческого билета в файле'})
            seen_keys.add(keypair)
            target=row(db, '''SELECT id FROM dorm_booking.users
                WHERE organization_id=:org AND lower(login)=lower(:login)
                  AND lower(btrim(student_ticket_number))=lower(btrim(:ticket))
                  AND role='STUDENT' AND deleted_at IS NULL FOR UPDATE''',
                org=oid,login=profile['login'],ticket=profile['ticket'])
            if not target:
                errors.append({'row':profile['row'],'error':'Студенческий билет с такой парой логин + номер билета не найден'})
            else:
                profile['user_id']=target['id']
    if errors:
        db.rollback()
        return {'ok':False,'errors':errors[:100],'total_errors':len(errors),'total':len(records),'imported':0}

    try:
        db.execute(text("SELECT set_config('dorm_booking.student_group_profile_update','on',true)"))
        for key, profiles in groups.items():
            first=profiles[0]
            db.execute(text('''UPDATE dorm_booking.users SET last_name=:last,first_name=:first,middle_name=:middle,
                gender=:gender,citizenship_category=:cit WHERE organization_id=:org AND lower(login)=lower(:login)
                AND role='STUDENT' AND deleted_at IS NULL'''),
                {'last':first['last_name'],'first':first['first_name'],'middle':first['middle_name'],
                 'gender':first['gender'],'cit':first['citizenship_category'],'org':oid,'login':first['login']})
        for profile in prepared:
            db.execute(text('''UPDATE dorm_booking.users SET education_basis=:basis,study_status=:study,
                study_start_date=:start,study_end_date=:finish,benefit=:benefit,faculty=:faculty,
                education_program=:program,course_number=:course,education_level=:level,
                study_form=:form,group_name=:group_name
                WHERE id=:id AND organization_id=:org AND role='STUDENT' AND deleted_at IS NULL'''),
                {'basis':profile['education_basis'],'study':profile['study_status'],'start':profile['study_start_date'],
                 'finish':profile['study_end_date'],'benefit':profile['benefit'],'faculty':profile['faculty'],
                 'program':profile['education_program'],'course':profile['course_number'],'level':profile['education_level'],
                 'form':profile['study_form'],'group_name':profile['group_name'],'id':profile['user_id'],'org':oid})
        log(db,u,'IMPORT_STUDENT_UPDATES','users',None,'Обновлены данные студенческих билетов',{'rows_success':len(prepared)})
        db.commit()
        return {'ok':True,'imported':len(prepared),'total':len(records),'errors':[]}
    except HTTPException:
        db.rollback(); raise
    except SQLAlchemyError as exc:
        db.rollback(); raise wrap_db_error(exc)


@app.post('/api/admin/users/import-settlement')
async def import_student_settlement_assignments(file: UploadFile=File(...), db: Session=Depends(db_session), u: dict=Depends(current_user)):
    # Import allowed dormitory groups and settlement windows by login + ticket number.
    oid=org_admin(u)
    if not file.filename or not file.filename.lower().endswith('.xlsx'):
        fail('Загрузите файл Excel (.xlsx)')
    raw=await file.read(MAX_UPLOAD_BYTES+1)
    if len(raw)>MAX_UPLOAD_BYTES: fail('Файл превышает ограничение загрузки',413)
    required={'login','student_ticket_number','allowed_dormitory_group','settlement_start_date','settlement_end_date'}
    try:
        records=_read_student_xlsx_records(raw,required,SETTLEMENT_IMPORT_HEADERS,'Назначения поселения')
    except ValueError as exc:
        return {'ok':False,'imported':0,'total':0,'total_errors':1,'errors':[{'row':1,'error':str(exc)}]}
    except Exception:
        fail('Не удалось прочитать Excel. Проверьте формат XLSX и названия столбцов')
    if len(records)>MAX_IMPORT_ROWS: fail(f'Превышен лимит строк: {MAX_IMPORT_ROWS}')
    if not records: return {'ok':False,'imported':0,'total':0,'total_errors':1,'errors':[{'row':2,'error':'Файл не содержит строк для обновления'}]}
    errors=[]; prepared=[]; seen=set()
    for number,rec in records:
        login=str(rec.get('login') or '').strip(); ticket=str(rec.get('student_ticket_number') or '').strip()
        problems=[]
        if not login: problems.append('Логин: обязательное поле не заполнено')
        if not ticket: problems.append('Номер студенческого билета: обязательное поле не заполнено')
        if len(login)>160: problems.append('Логин: максимальная длина 160 символов')
        if len(ticket)>100: problems.append('Номер студенческого билета: максимальная длина 100 символов')
        group=None; start=None; end=None; until=False; violations=None
        try: group=_normalize_settlement_group(rec.get('allowed_dormitory_group'))
        except ValueError as exc: problems.append(f'Доступные общежития: {exc}')
        try: violations=normalize_violations(rec.get('violation_1'),rec.get('violation_2'),rec.get('violation_reason'),required=group=='NONE')
        except ValueError as exc: problems.append(str(exc))
        try: start=_excel_date_value(rec.get('settlement_start_date'))
        except (ValueError,OverflowError) as exc: problems.append(f'Дата начала поселения: {exc}')
        end_raw=rec.get('settlement_end_date')
        end_text=str(end_raw or '').strip().upper().replace('Ё','Е')
        if end_text in ('○','О','O','ДО ОКОНЧАНИЯ СРОКА ОБУЧЕНИЯ','ДО ОКОНЧАНИЯ ОБУЧЕНИЯ','UNTIL_STUDY_END'):
            until=True
        else:
            try: end=_excel_date_value(end_raw)
            except (ValueError,OverflowError) as exc: problems.append(f'Дата окончания поселения: {exc}')
        key=(login.casefold(),ticket.casefold())
        if key in seen: problems.append('Пара логин + номер студенческого билета повторяется в файле')
        seen.add(key)
        if problems:
            errors.append({'row':number,'error':'; '.join(problems)}); continue
        prepared.append({'row':number,'login':login,'ticket':ticket,'key':key,'group':group,'start':start,'end':end,'until':until,'violations':violations})
    by_login={}
    for item in prepared:
        by_login.setdefault(item['key'][0],[]).append(item)
    for items in by_login.values():
        if len({item['violations'] for item in items})>1:
            errors.extend({'row':item['row'],'error':'Нарушения и причина должны совпадать для всех билетов одного логина'} for item in items)
    if errors: return {'ok':False,'errors':errors[:100],'total_errors':len(errors),'total':len(records),'imported':0}

    for login_key in sorted({item['key'][0] for item in prepared}):
        db.execute(text('SELECT pg_advisory_xact_lock(hashtext(:org),hashtext(:login))'),{'org':str(oid),'login':login_key})
    for item in prepared:
        target=row(db, '''SELECT id,study_end_date FROM dorm_booking.users
            WHERE organization_id=:org AND lower(login)=lower(:login)
              AND lower(btrim(student_ticket_number))=lower(btrim(:ticket))
              AND role='STUDENT' AND deleted_at IS NULL FOR UPDATE''',
            org=oid,login=item['login'],ticket=item['ticket'])
        if not target:
            errors.append({'row':item['row'],'error':'Студенческий билет с такой парой логин + номер билета не найден'})
            continue
        if item['start'] and target.get('study_end_date') and (item['end'] is None or item['end']==_as_date(target['study_end_date'])):
            item['until']=True
        try:
            item['group'],item['start'],item['end'],item['until']=validate_student_settlement_fields(
                item['group'],item['start'],item['end'],item['until'],target.get('study_end_date'))
        except ValueError as exc:
            errors.append({'row':item['row'],'error':str(exc)}); continue
        item['user_id']=target['id']
    if errors:
        db.rollback()
        return {'ok':False,'errors':errors[:100],'total_errors':len(errors),'total':len(records),'imported':0}
    try:
        for item in prepared:
            db.execute(text('''UPDATE dorm_booking.users SET allowed_dormitory_group=:group,
                settlement_start_date=:start,settlement_end_date=:finish,settlement_until_study_end=:until
                WHERE id=:id AND organization_id=:org AND role='STUDENT' AND deleted_at IS NULL'''),
                {'group':item['group'],'start':item['start'],'finish':item['end'],'until':item['until'],'id':item['user_id'],'org':oid})
        for items in by_login.values():
            apply_student_violations(db,oid,items[0]['login'],items[0]['violations'])
        log(db,u,'IMPORT_STUDENT_SETTLEMENT_ASSIGNMENTS','users',None,'Обновлены доступные общежития и периоды поселения',{'rows_success':len(prepared)})
        db.commit()
        return {'ok':True,'imported':len(prepared),'total':len(records),'errors':[]}
    except HTTPException:
        db.rollback(); raise
    except SQLAlchemyError as exc:
        db.rollback(); raise wrap_db_error(exc)


@app.get('/api/admin/seasons')
def admin_seasons(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    return rows(db, """SELECT s.id,s.code,s.name,s.is_active,
      COALESCE(array_agg(sm.month_number ORDER BY sm.month_number)
        FILTER(WHERE sm.month_number IS NOT NULL),'{}'::smallint[]) AS months
      FROM dorm_booking.tariff_seasons s
      LEFT JOIN dorm_booking.tariff_season_months sm ON sm.season_id=s.id
      WHERE s.organization_id=:org GROUP BY s.id ORDER BY s.name""",org=oid)


class SeasonInput(BaseModel):
    name: str=Field(min_length=1,max_length=150)
    months: list[int]
    is_active: bool=True


def validate_season_months(months:list[int]):
    if not months or len(set(months)) != len(months) or any(m<1 or m>12 for m in months):
        fail('Выберите уникальные месяцы сезона от 1 до 12',422)


@app.post('/api/admin/seasons')
def admin_create_season(body:SeasonInput,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    validate_season_months(body.months)
    try:
        sid=scalar(db, """INSERT INTO dorm_booking.tariff_seasons(organization_id,code,name,is_active)
              VALUES(:org,:code,:name,:active) RETURNING id""",
              org=oid,code='SYS_NEW_'+secrets.token_hex(12).upper(),name=body.name.strip(),active=body.is_active)
        code=f'SYS_SEASON_{sid}'
        if scalar(db,'SELECT 1 FROM dorm_booking.tariff_seasons WHERE organization_id=:org AND code=:code',org=oid,code=code):
            code='SYS_SEASON_'+secrets.token_hex(10).upper()
        db.execute(text('UPDATE dorm_booking.tariff_seasons SET code=:code WHERE id=:id'),{'code':code,'id':sid})
        for month in sorted(body.months):
            db.execute(text("INSERT INTO dorm_booking.tariff_season_months(season_id,organization_id,month_number) VALUES(:id,:org,:month)"),{'id':sid,'org':oid,'month':month})
        log(db,u,'SEASON_CREATED','tariff_seasons',sid)
        db.commit()
        return {'id':sid}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


@app.put('/api/admin/seasons/{season_id}')
def admin_update_season(season_id:int,body:SeasonInput,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    validate_season_months(body.months)
    if not row(db,'SELECT id FROM dorm_booking.tariff_seasons WHERE id=:id AND organization_id=:org FOR UPDATE',id=season_id,org=oid):
        fail('Сезон не найден',404)
    try:
        db.execute(text('UPDATE dorm_booking.tariff_seasons SET name=:name,is_active=:active WHERE id=:id'),
                   {'name':body.name.strip(),'active':body.is_active,'id':season_id})
        db.execute(text('DELETE FROM dorm_booking.tariff_season_months WHERE season_id=:id'),{'id':season_id})
        for month in sorted(body.months):
            db.execute(text('INSERT INTO dorm_booking.tariff_season_months(season_id,organization_id,month_number) VALUES(:id,:org,:month)'),
                      {'id':season_id,'org':oid,'month':month})
        log(db,u,'SEASON_UPDATED','tariff_seasons',season_id)
        db.commit()
        return {'ok':True}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


@app.get('/api/admin/tariffs')
def admin_tariffs(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    if not scalar(db,"SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='dorm_booking' AND table_name='tariffs' AND column_name='tariff_number')"):
        fail('Не выполнена миграция v6.21: отсутствует номер тарифа внутри организации.',503)
    return {'tariffs':rows(db,"""SELECT t.*,bu.name AS building_name,c.name AS category_name,
       t.amount AS monthly_amount,s.name AS season_name FROM dorm_booking.tariffs t
       JOIN dorm_booking.buildings bu ON bu.id=t.building_id
       JOIN dorm_booking.comfort_categories c ON c.id=t.comfort_category_id
       LEFT JOIN dorm_booking.tariff_seasons s ON s.id=t.season_id
       WHERE t.organization_id=:o ORDER BY bu.name ASC,t.amount DESC,t.id ASC""",o=oid),
       'policy':row(db,"SELECT * FROM dorm_booking.booking_fee_policies WHERE organization_id=:o AND occupant_category='ANY' AND citizenship_category='ANY'",o=oid),
       'seasons':rows(db,'SELECT * FROM dorm_booking.tariff_seasons WHERE organization_id=:o',o=oid)}


class TariffStatusIn(BaseModel):
    """ACTIVE is available for new bookings; INACTIVE is the tariff archive."""
    status: str


@app.put('/api/admin/tariffs/{tariff_id}/status')
def admin_tariff_change_status(
    tariff_id: int,
    body: TariffStatusIn,
    db: Session = Depends(db_session),
    u: dict = Depends(current_user),
):
    """Archive/restore only this organization's tariff; retain historical bookings."""
    oid = org_admin(u)
    if body.status not in ('ACTIVE', 'INACTIVE'):
        fail('Допустимые статусы тарифа: ACTIVE и INACTIVE')

    try:
        tariff = row(db, """
            SELECT id, status, building_id, comfort_category_id, room_capacity,
                   occupant_category, citizenship_category, season_id
            FROM dorm_booking.tariffs
            WHERE id = :tariff_id AND organization_id = :org_id
            FOR UPDATE
        """, tariff_id=tariff_id, org_id=oid)

        if tariff is None:
            fail('Тариф не найден в вашей организации', 404)

        if tariff['status'] == body.status:
            return {'ok': True, 'id': tariff_id, 'status': body.status, 'unchanged': True}

        if body.status == 'ACTIVE':
            # Matches the two unique indexes on ACTIVE tariffs, including NULL seasons.
            existing_id = scalar(db, """
                SELECT id
                FROM dorm_booking.tariffs
                WHERE organization_id = :org_id
                  AND building_id = :building_id
                  AND comfort_category_id = :category_id
                  AND room_capacity = :room_capacity
                  AND occupant_category = :occupant_category
                  AND citizenship_category = :citizenship_category
                  AND season_id IS NOT DISTINCT FROM :season_id
                  AND status = 'ACTIVE'
                  AND id <> :tariff_id
                LIMIT 1
            """, org_id=oid, building_id=tariff['building_id'],
                 category_id=tariff['comfort_category_id'],
                 room_capacity=tariff['room_capacity'],
                 occupant_category=tariff['occupant_category'],
                 citizenship_category=tariff['citizenship_category'],
                 season_id=tariff['season_id'], tariff_id=tariff_id)
            if existing_id is not None:
                fail('Нельзя восстановить тариф: уже есть активный тариф с такими же параметрами', 409)

        db.execute(text("""
            UPDATE dorm_booking.tariffs
            SET status = :status
            WHERE id = :tariff_id AND organization_id = :org_id
        """), {'status': body.status, 'tariff_id': tariff_id, 'org_id': oid})

        log(db, u, 'TARIFF_ACTIVATED' if body.status == 'ACTIVE' else 'TARIFF_ARCHIVED',
            'tariffs', tariff_id,
            'Тариф восстановлен из архива' if body.status == 'ACTIVE' else 'Тариф перемещён в архив',
            details={'old_status': tariff['status'], 'new_status': body.status})
        db.commit()
        return {'ok': True, 'id': tariff_id, 'status': body.status}

    except IntegrityError as exc:
        db.rollback()
        constraint = getattr(getattr(exc.orig, 'diag', None), 'constraint_name', None)
        if body.status == 'ACTIVE' and constraint in (
            'uq_tariff_active_year_round', 'uq_tariff_active_season'
        ):
            fail('Нельзя восстановить тариф: уже есть активный тариф с такими же параметрами', 409)
        raise wrap_db_error(exc)
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


class TariffBulkStatusIn(BaseModel):
    tariff_ids: list[int]
    status: str


@app.post('/api/admin/tariffs/bulk-status')
def admin_tariffs_bulk_status(
    body: TariffBulkStatusIn,
    db: Session = Depends(db_session),
    u: dict = Depends(current_user),
):
    """Apply archive/restore atomically to explicitly selected tariff IDs."""
    oid = org_admin(u)
    if body.status not in ('ACTIVE', 'INACTIVE'):
        fail('Допустимые статусы тарифа: ACTIVE и INACTIVE')
    if not body.tariff_ids or len(body.tariff_ids) > 5000:
        fail('Выберите тарифы (не более 5000)')

    ids = sorted(set(body.tariff_ids))
    try:
        selected = rows(db, """
            SELECT id, status
            FROM dorm_booking.tariffs
            WHERE organization_id = :org AND id = ANY(:ids)
            ORDER BY id
            FOR UPDATE
        """, org=oid, ids=ids)
        if len(selected) != len(ids):
            fail('Некоторые тарифы не принадлежат вашей организации', 403)

        to_change = [tariff['id'] for tariff in selected if tariff['status'] != body.status]
        if body.status == 'ACTIVE' and to_change:
            # Check conflicts with both already-active rates and other selected
            # archived rates. The unique indexes remain the final race guard.
            conflict = row(db, """
                SELECT a.id AS restoring_id, b.id AS conflicting_id
                FROM dorm_booking.tariffs a
                JOIN dorm_booking.tariffs b
                  ON b.organization_id = a.organization_id
                 AND b.building_id = a.building_id
                 AND b.comfort_category_id = a.comfort_category_id
                 AND b.room_capacity = a.room_capacity
                 AND b.occupant_category = a.occupant_category
                 AND b.citizenship_category = a.citizenship_category
                 AND b.season_id IS NOT DISTINCT FROM a.season_id
                 AND b.id <> a.id
                 AND (b.status = 'ACTIVE' OR b.id = ANY(:ids))
                WHERE a.organization_id = :org
                  AND a.id = ANY(:ids)
                  AND a.status = 'INACTIVE'
                LIMIT 1
            """, org=oid, ids=to_change)
            if conflict:
                fail('Нельзя восстановить выбранные тарифы: существует активный или повторяющийся тариф с такими же параметрами', 409)

        if to_change:
            db.execute(text("""
                UPDATE dorm_booking.tariffs
                SET status = :status
                WHERE organization_id = :org AND id = ANY(:ids)
            """), {'status': body.status, 'org': oid, 'ids': to_change})

        log(db, u,
            'TARIFF_BULK_ACTIVATED' if body.status == 'ACTIVE' else 'TARIFF_BULK_ARCHIVED',
            'tariffs', None,
            'Массовое восстановление тарифов' if body.status == 'ACTIVE' else 'Массовая архивация тарифов',
            details={'ids': to_change, 'status': body.status, 'unchanged': len(ids) - len(to_change)})
        db.commit()
        return {'ok': True, 'count': len(to_change), 'unchanged': len(ids) - len(to_change),
                'status': body.status}

    except HTTPException:
        db.rollback()
        raise
    except IntegrityError as exc:
        db.rollback()
        constraint = getattr(getattr(exc.orig, 'diag', None), 'constraint_name', None)
        if body.status == 'ACTIVE' and constraint in ('uq_tariff_active_year_round', 'uq_tariff_active_season'):
            fail('Восстановление невозможно: среди тарифов уже есть активный дубликат', 409)
        raise wrap_db_error(exc)
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


class TariffPriceEdit(BaseModel):
    amount: Decimal = Field(ge=0, decimal_places=2, max_digits=12)
    billing_unit: str = 'MONTH'


@app.put('/api/admin/tariffs/{tariff_id}/price')
def admin_edit_tariff_price(tariff_id: int, body: TariffPriceEdit,
                            db: Session = Depends(db_session), u: dict = Depends(current_user)):
    org_id = org_admin(u)
    if body.billing_unit not in ('MONTH','DAY'):
        fail('Единица оплаты: MONTH (месяц) или DAY (сутки)', 422)
    target = row(db, """SELECT id,status FROM dorm_booking.tariffs
        WHERE id=:id AND organization_id=:org FOR UPDATE""",id=tariff_id,org=org_id)
    if not target:
        fail('Тариф не найден',404)
    if target['status']!='ACTIVE':
        fail('Архивный тариф нельзя редактировать. Сначала восстановите его.',409)
    try:
        db.execute(text("""UPDATE dorm_booking.tariffs SET amount=:amount,billing_unit=:unit
            WHERE id=:id AND organization_id=:org"""),
            {'amount':body.amount,'unit':body.billing_unit,'id':tariff_id,'org':org_id})
        affected=scalar(db, 'SELECT count(*) FROM dorm_booking.bed_tariff_links WHERE tariff_id=:id AND organization_id=:org',id=tariff_id,org=org_id)
        affected_pools=scalar(db, 'SELECT count(*) FROM dorm_booking.quota_pool_tariff_links WHERE tariff_id=:id AND organization_id=:org',id=tariff_id,org=org_id)
        log(db,u,'TARIFF_PRICE_UPDATED','tariffs',tariff_id,details={'affected_beds':affected,'affected_pools':affected_pools})
        db.commit()
        return {'ok':True,'id':tariff_id,'affected_beds':affected,'affected_pools':affected_pools}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


class TariffIn(BaseModel):
    billing_unit:str='MONTH'
    citizenship_category:str='ANY'
    building_id:int
    category_id:int
    room_capacity:int=Field(ge=1)
    occupant_category:str='ANY'
    season_id:Optional[int]=None
    monthly_amount:float=Field(ge=0)


@app.post('/api/admin/tariffs')
def create_tariff(body:TariffIn,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    if body.occupant_category not in ('ANY','BUDGET','PAID','GUEST'):
        fail('Неверная категория жильца')
    if body.citizenship_category not in ('ANY','RUSSIAN','FOREIGN'):
        fail('Неверная категория гражданства')
    if body.billing_unit not in ('MONTH','DAY'):
        fail('Неверная единица тарифа')
    try:
        tid=scalar(db,"""INSERT INTO dorm_booking.tariffs(organization_id,building_id,comfort_category_id,
             room_capacity,occupant_category,citizenship_category,season_id,amount,billing_unit)
             VALUES (:o,:b,:c,:cap,:occupant,:cit,:season,:amount,:unit) RETURNING id""",
             o=oid,b=body.building_id,c=body.category_id,cap=body.room_capacity,
             occupant=body.occupant_category,cit=body.citizenship_category,season=body.season_id,amount=body.monthly_amount,unit=body.billing_unit)
        log(db,u,'TARIFF_CREATED','tariffs',tid)
        db.commit()
        return {'id':tid}
    except SQLAlchemyError as e:
        db.rollback()
        raise wrap_db_error(e)



class OneCBedTariffIn(BaseModel):
    # The room parameters are verified again while the bed and room are locked.
    room_id: int = Field(gt=0)
    building_id: int = Field(gt=0)
    category_id: int = Field(gt=0)
    capacity: int = Field(gt=0)
    tariff_id: Optional[int] = Field(default=None, gt=0)
    monthly_amount: Optional[Decimal] = Field(default=None, ge=0, max_digits=12, decimal_places=2, allow_inf_nan=False)
    billing_unit: Literal['MONTH', 'DAY'] = 'MONTH'
    occupant_category: Literal['ANY','BUDGET','PAID','GUEST'] = 'ANY'
    citizenship_category: Literal['ANY','RUSSIAN','FOREIGN'] = 'ANY'
    season_id: Optional[int] = Field(default=None, gt=0)


def _onec_tariff_bed_context(db, oid, bed_id, lock=False):
    # Only this organization's physical inventory is writable. Using an explicit
    # bed ID (not a public tariff number) prevents cross-organization links.
    bed = row(db, """SELECT b.id,b.room_id,b.status,b.tariff_id,r.building_id,
          r.comfort_category_id AS category_id,r.capacity
        FROM dorm_booking.beds b JOIN dorm_booking.rooms r
          ON r.id=b.room_id AND r.organization_id=b.organization_id
        WHERE b.id=:id AND b.organization_id=:org""" +
        (' FOR UPDATE OF b,r' if lock else ''), id=bed_id, org=oid)
    if not bed:
        fail('Койко-место не найдено в вашей организации',404)
    if bed['status']=='ARCHIVED':
        fail('Сначала введите койко-место в эксплуатацию',409)
    if not bed['category_id']:
        fail('Сначала укажите категорию комфортности комнаты',409)
    return bed


@app.get('/api/admin/onec/beds/{bed_id}/tariffs')
def onec_bed_tariff_options(bed_id:int, db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    bed=_onec_tariff_bed_context(db,oid,bed_id)
    tariffs=rows(db,"""SELECT t.id,t.tariff_number,t.amount,t.billing_unit,t.occupant_category,
          t.citizenship_category,t.season_id,s.name AS season_name,
          EXISTS(SELECT 1 FROM dorm_booking.bed_tariff_links l
            WHERE l.bed_id=:bed AND l.organization_id=:org AND l.tariff_id=t.id) AS already_linked
        FROM dorm_booking.tariffs t LEFT JOIN dorm_booking.tariff_seasons s ON s.id=t.season_id
        WHERE t.organization_id=:org AND t.building_id=:building AND t.comfort_category_id=:category
          AND t.room_capacity=:capacity AND t.status='ACTIVE' ORDER BY t.tariff_number""",
        bed=bed_id,org=oid,building=bed['building_id'],category=bed['category_id'],capacity=bed['capacity'])
    return {'bed':bed,'tariffs':tariffs,
            'seasons':rows(db,'SELECT id,name FROM dorm_booking.tariff_seasons WHERE organization_id=:org ORDER BY name,id',org=oid)}


@app.post('/api/admin/onec/beds/{bed_id}/tariffs')
def onec_add_bed_tariff(bed_id:int, body:OneCBedTariffIn,
                        db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    try:
        # Serialize creation of equivalent tariffs (also for different beds).
        # Use the hierarchy lock in the same order as the bed edit operation.
        db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended('onec-hierarchy:' || CAST(:org AS text),0))"),{'org':oid})
        bed=_onec_tariff_bed_context(db,oid,bed_id,lock=True)
        if any(int(bed[key])!=getattr(body,key) for key in ('room_id','building_id','category_id','capacity')):
            fail('Характеристики комнаты изменились. Закройте окно и откройте его заново.',409)
        tid=body.tariff_id
        created=False
        if tid is None:
            if body.monthly_amount is None:
                fail('Укажите стоимость тарифа',422)
            if not scalar(db,"SELECT 1 FROM dorm_booking.comfort_categories WHERE id=:id AND organization_id=:org AND is_active",id=bed['category_id'],org=oid):
                fail('Категория комфортности неактивна',409)
            if body.season_id is not None and not scalar(db,"SELECT 1 FROM dorm_booking.tariff_seasons WHERE id=:id AND organization_id=:org",id=body.season_id,org=oid):
                fail('Сезон не найден в вашей организации',422)
            # The existing schema prohibits duplicate active tariffs with identical
            # scope. Reuse an exact match; never silently change a shared tariff.
            params=dict(org=oid,building=bed['building_id'],category=bed['category_id'],capacity=bed['capacity'],
                        occupant=body.occupant_category,cit=body.citizenship_category,season=body.season_id)
            existing=row(db,"""SELECT id,tariff_number,amount,billing_unit FROM dorm_booking.tariffs
              WHERE organization_id=:org AND building_id=:building AND comfort_category_id=:category
                AND room_capacity=:capacity AND occupant_category=:occupant AND citizenship_category=:cit
                AND season_id IS NOT DISTINCT FROM CAST(:season AS bigint) AND status='ACTIVE' FOR UPDATE""",**params)
            if existing:
                if Decimal(str(existing['amount']))!=body.monthly_amount or existing['billing_unit']!=body.billing_unit:
                    fail(f"Уже есть активный тариф №{existing['tariff_number']} с такими условиями. Выберите его в списке или задайте другие условия. Общая цена не изменена.",409)
                tid=existing['id']
            else:
                tid=scalar(db,"""INSERT INTO dorm_booking.tariffs
                  (organization_id,building_id,comfort_category_id,room_capacity,occupant_category,citizenship_category,season_id,amount,billing_unit)
                  VALUES (:org,:building,:category,:capacity,:occupant,:cit,:season,:amount,:unit) RETURNING id""",
                  **params,amount=body.monthly_amount,unit=body.billing_unit)
                created=True
                log(db,u,'TARIFF_CREATED','tariffs',tid)
        # Hold the selected tariff until commit, so concurrent archival cannot
        # turn an otherwise valid assignment into an inactive link.
        if not scalar(db,"SELECT id FROM dorm_booking.tariffs WHERE id=:id AND organization_id=:org FOR UPDATE",id=tid,org=oid):
            fail('Тариф не найден в вашей организации',404)
        # Reuse the existing policy validator. Append, rather than replace, links.
        validate_assigned_tariffs(db,oid,bed['building_id'],bed['category_id'],bed['capacity'],[tid])
        db.execute(text("""INSERT INTO dorm_booking.bed_tariff_links(organization_id,bed_id,tariff_id)
          VALUES (:org,:bed,:tid) ON CONFLICT (bed_id,tariff_id) DO NOTHING"""),{'org':oid,'bed':bed_id,'tid':tid})
        # Preserve other links and the primary legacy tariff when it is active.
        db.execute(text("""UPDATE dorm_booking.beds b SET tariff_id=:tid WHERE b.id=:bed AND b.organization_id=:org
          AND NOT EXISTS(SELECT 1 FROM dorm_booking.tariffs t
            WHERE t.id=b.tariff_id AND t.organization_id=b.organization_id AND t.status='ACTIVE')"""),
          {'org':oid,'bed':bed_id,'tid':tid})
        log(db,u,'BED_UPDATED','beds',bed_id,details={'added_tariff_id':tid,'source':'onec'})
        number=scalar(db,"SELECT tariff_number FROM dorm_booking.tariffs WHERE id=:id AND organization_id=:org",id=tid,org=oid)
        publication=_onec_try_publish_bed(db,u,oid,bed_id,room_id=bed['room_id'])
        db.commit()
        return {'id':tid,'tariff_number':number,'created':created,**publication}
    except HTTPException:
        db.rollback()
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)

@app.put('/api/admin/tariffs/{tariff_id}')
def edit_tariff(tariff_id:int,body:TariffIn,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    if body.occupant_category not in ('ANY','BUDGET','PAID','GUEST') or body.citizenship_category not in ('ANY','RUSSIAN','FOREIGN'):
        fail('Некорректная категория проживающего или гражданство',422)
    if body.billing_unit not in ('MONTH','DAY'):
        fail('Укажите корректную единицу тарифа',422)
    current=row(db,"""SELECT * FROM dorm_booking.tariffs WHERE id=:id AND organization_id=:org FOR UPDATE""",id=tariff_id,org=oid)
    if not current:
        fail('Тариф не найден',404)
    if current['status']!='ACTIVE':
        fail('Архивный тариф сначала необходимо восстановить',409)
    structure_changed=(int(current['building_id'])!=body.building_id or
          int(current['comfort_category_id'])!=body.category_id or
          int(current['room_capacity'])!=body.room_capacity)
    attached=int(scalar(db,"SELECT count(*) FROM dorm_booking.bed_tariff_links WHERE tariff_id=:id AND organization_id=:org",id=tariff_id,org=oid) or 0)
    pool_attached=int(scalar(db,"SELECT count(*) FROM dorm_booking.quota_pool_tariff_links WHERE tariff_id=:id AND organization_id=:org",id=tariff_id,org=oid) or 0)
    if structure_changed and (attached or pool_attached):
        fail(f'Тариф назначен объектам размещения: койко-местам - {attached}, пулам - {pool_attached}. Сначала переназначьте его, затем измените общежитие, категорию или вместимость.',409)
    if not scalar(db,"SELECT 1 FROM dorm_booking.buildings WHERE id=:id AND organization_id=:org",id=body.building_id,org=oid):
        fail('Общежитие не относится к организации',422)
    if not scalar(db,"SELECT 1 FROM dorm_booking.comfort_categories WHERE id=:id AND organization_id=:org",id=body.category_id,org=oid):
        fail('Категория комфортности не относится к организации',422)
    if body.season_id is not None and not scalar(db,"SELECT 1 FROM dorm_booking.tariff_seasons WHERE id=:id AND organization_id=:org",id=body.season_id,org=oid):
        fail('Тарифный сезон не относится к организации',422)
    try:
        db.execute(text("""UPDATE dorm_booking.tariffs SET building_id=:building,
            comfort_category_id=:category,room_capacity=:capacity,
            occupant_category=:occupant,citizenship_category=:citizenship,
            season_id=:season,amount=:amount,billing_unit=:unit
            WHERE id=:id AND organization_id=:org"""),
            {'building':body.building_id,'category':body.category_id,'capacity':body.room_capacity,
             'occupant':body.occupant_category,'citizenship':body.citizenship_category,
             'season':body.season_id,'amount':Decimal(str(body.monthly_amount)),
             'unit':body.billing_unit,'id':tariff_id,'org':oid})
        log(db,u,'TARIFF_UPDATED','tariffs',tariff_id,details={'affected_beds':attached})
        db.commit()
        return {'ok':True,'id':tariff_id,'affected_beds':attached}
    except SQLAlchemyError as e:
        db.rollback()
        raise wrap_db_error(e)


class FeeIn(BaseModel):
    occupant_category:str='ANY'
    citizenship_category:str='ANY'
    mode:str
    fixed_amount:Optional[float]=None
    multiplier:Optional[float]=None


@app.put('/api/admin/fee-policy')
def update_fee(body:FeeIn,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    if body.mode not in ('FIXED','TARIFF_MULTIPLIER','TARIFF_TIERS'):
        fail('Неизвестная модель оплаты')
    if body.multiplier is not None and body.multiplier<0:
        fail('Коэффициент не может быть отрицательным')
    try:
        db.execute(text("""INSERT INTO dorm_booking.booking_fee_policies(organization_id,occupant_category,citizenship_category,mode,fixed_amount,multiplier)
         VALUES(:o,:cat,:cit,:mode,:fixed,:k) ON CONFLICT(organization_id,occupant_category,citizenship_category) DO UPDATE SET
         mode=excluded.mode,fixed_amount=excluded.fixed_amount,multiplier=excluded.multiplier"""),
         dict(o=oid,cat=body.occupant_category,cit=body.citizenship_category,mode=body.mode,fixed=body.fixed_amount,k=body.multiplier))
        log(db,u,'FEE_POLICY_UPDATED','booking_fee_policies',None)
        db.commit()
        return {'ok':True}
    except SQLAlchemyError as e:
        db.rollback()
        raise wrap_db_error(e)


@app.get('/api/admin/logs')
def org_logs(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    return rows(db,"""SELECT l.*,COALESCE(l.details->>'actor_login',u.archived_login,u.login) AS actor_login,concat_ws(' ',u.last_name,u.first_name,u.middle_name) AS actor_name FROM dorm_booking.activity_logs l
      LEFT JOIN dorm_booking.users u ON u.id=l.actor_user_id
      WHERE l.organization_id=:o ORDER BY l.created_at DESC LIMIT 100""",o=org_admin(u))


@app.get('/api/platform/organizations')
def platform_orgs(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'PLATFORM_ADMIN')
    return rows(db,"""SELECT o.*,
      (SELECT count(*) FROM dorm_booking.buildings b WHERE b.organization_id=o.id)::INTEGER AS buildings,
      (SELECT count(*) FROM dorm_booking.users a WHERE a.organization_id=o.id AND a.role='ORG_ADMIN'
        AND a.deleted_at IS NULL)::INTEGER AS admins,
      (SELECT count(*) FROM dorm_booking.users a WHERE a.organization_id=o.id AND a.status='ACTIVE')::INTEGER AS active_users,
      (SELECT count(*) FROM dorm_booking.users a WHERE a.organization_id=o.id)::INTEGER AS users_total,
      (SELECT count(*) FROM dorm_booking.users a WHERE a.organization_id=o.id AND a.role='STUDENT')::INTEGER AS student_users,
      (SELECT count(*) FROM dorm_booking.users a WHERE a.organization_id=o.id AND a.role='ARCHIVED_ADMIN')::INTEGER AS archived_admins,
      (SELECT count(*) FROM dorm_booking.bookings bk WHERE bk.organization_id=o.id)::INTEGER AS bookings_total,
      (SELECT count(*) FROM dorm_booking.bookings bk WHERE bk.organization_id=o.id
        AND bk.status IN ('PENDING_ADMIN','CONFIRMED'))::INTEGER AS active_bookings,
      (SELECT count(*) FROM dorm_booking.beds b WHERE b.organization_id=o.id AND b.status='ACTIVE'
        AND NOT EXISTS (SELECT 1 FROM dorm_booking.quota_pool_beds pb
            JOIN dorm_booking.quota_pools pool ON pool.id=pb.pool_id
            WHERE pb.bed_id=b.id AND pool.status='ACTIVE' AND pool.deleted_at IS NULL))::INTEGER AS published_beds,
      (SELECT COALESCE(SUM(pool.quantity),0) FROM dorm_booking.quota_pools pool
         WHERE pool.organization_id=o.id AND pool.status='ACTIVE' AND pool.deleted_at IS NULL)::INTEGER AS published_quota,
      ((SELECT count(*) FROM dorm_booking.beds b WHERE b.organization_id=o.id AND b.status='ACTIVE'
        AND NOT EXISTS (SELECT 1 FROM dorm_booking.quota_pool_beds pb
            JOIN dorm_booking.quota_pools pool ON pool.id=pb.pool_id
            WHERE pb.bed_id=b.id AND pool.status='ACTIVE' AND pool.deleted_at IS NULL))
        + (SELECT COALESCE(SUM(pool.quantity),0) FROM dorm_booking.quota_pools pool
          WHERE pool.organization_id=o.id AND pool.status='ACTIVE' AND pool.deleted_at IS NULL))::INTEGER AS published
      FROM dorm_booking.organizations o ORDER BY o.id""")



class OrgIn(BaseModel):
    name: str = Field(min_length=2, max_length=255)
    short_name: str = Field(min_length=1, max_length=255)
    organization_type: str = 'UNIVERSITY'
    city: Optional[str] = Field(default=None, max_length=120)
    inn: Optional[str] = None
    kpp: Optional[str] = None
    ogrn: Optional[str] = None
    contact_phone: Optional[str] = None
    contact_email: Optional[str] = None
    website_url: Optional[str] = None


def clean_org_requisites(body):
    """Validate persisted organization requisites, even when entered manually."""
    result = {}
    for field, pattern, max_length in (
        ('inn', r'(?:[0-9]{10}|[0-9]{12})', 12),
        ('kpp', r'[0-9]{9}', 9),
        ('ogrn', r'(?:[0-9]{13}|[0-9]{15})', 15),
        ('contact_phone', None, 32),
        ('contact_email', None, 320),
        ('website_url', None, 2048),
    ):
        v = getattr(body, field, None)
        v = str(v).strip() if v is not None else ''
        if len(v) > max_length or (pattern and v and not re.fullmatch(pattern, v)):
            fail(f'Некорректное значение поля {field}')
        result[field] = v or None
    if result['contact_email'] and not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', result['contact_email']):
        fail('Некорректный контактный email')
    if result['website_url'] and not re.fullmatch(r'https?://[^\s]+', result['website_url'], re.IGNORECASE):
        fail('Сайт должен начинаться с https:// или http://')
    return result


@app.get('/api/organizations/lookup')
def api_organization_lookup(inn: str, u: dict=Depends(current_user)):
    """OfData key never goes to client; both admin roles can request an INN."""
    roles(u, 'PLATFORM_ADMIN', 'ORG_ADMIN')
    if not OFDATA_API_KEY:
        fail('Поиск по ИНН не настроен: заполните OFDATA_API_KEY в backend/.env', 503)
    from ofdata_lookup import lookup_company_by_inn, OfDataFailure
    try:
        return lookup_company_by_inn(inn, OFDATA_API_KEY, OFDATA_TIMEOUT_SECONDS)
    except ValueError as e:
        fail(str(e), 422)
    except OfDataFailure as e:
        fail(str(e), e.status)


def ensure_unique_organization_inn(db: Session, inn: Optional[str], exclude_id: Optional[int] = None):
    """Check INN without an untyped NULL bind parameter.

    PostgreSQL can raise SQLSTATE 42P08 / 42P18 for ``:exclude IS NULL``
    when the driver sends an untyped None. The create and update paths have
    separate statements with explicit bind casts; both are parameterized.
    The unique database index remains the final concurrent-write safeguard.
    """
    cleaned_inn = (inn or '').strip()
    if not cleaned_inn:
        return
    sql = ("SELECT id, short_name FROM dorm_booking.organizations "
           "WHERE btrim(inn) = CAST(:inn AS text)")
    params = {'inn': cleaned_inn}
    if exclude_id is not None:
        sql += " AND id <> CAST(:exclude_id AS bigint)"
        params['exclude_id'] = int(exclude_id)
    match = row(db, sql + " LIMIT 1", **params)
    if match:
        fail(f'Организация с ИНН {cleaned_inn} уже существует: '
             f'{match["short_name"]} (№{match["id"]}).', 409)


@app.post('/api/platform/organizations')
def platform_org_create(body:OrgIn, request: Request,
                        db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'PLATFORM_ADMIN')
    if body.organization_type not in ('UNIVERSITY','APARTMENT_OPERATOR'):
        fail('Неверный тип организации')
    stage = 'сохранение организации'
    try:
        fields = clean_org_requisites(body)
        stage = 'проверка уникальности ИНН'
        ensure_unique_organization_inn(db, fields['inn'])
        stage = 'сохранение организации'
        oid=scalar(db,"""INSERT INTO dorm_booking.organizations
          (name,short_name,organization_type,city,inn,kpp,ogrn,contact_phone,contact_email,website_url)
          VALUES(:name,:short,:type,:city,:inn,:kpp,:ogrn,:contact_phone,:contact_email,:website_url)
          RETURNING id""",name=body.name.strip(),short=body.short_name.strip(),type=body.organization_type,
          city=(body.city or '').strip() or None,**fields)
        stage = 'запись события в журнал действий'
        log(db,u,'ORGANIZATION_CREATED','organizations',oid,body.name,org_id=oid)
        stage = 'подтверждение транзакции'
        db.commit()
        return {'id':oid}
    except SQLAlchemyError as e:
        db.rollback()
        source = getattr(e, 'orig', e)
        diag = getattr(source, 'diag', None)
        request.state.db_error = {
            'stage': stage,
            'sqlstate': getattr(source, 'sqlstate', None) or getattr(source, 'pgcode', None),
            'constraint': getattr(diag, 'constraint_name', None),
            'column': getattr(diag, 'column_name', None),
        }
        raise organization_creation_db_error(e, stage)


@app.put('/api/platform/organizations/{organization_id}')
def platform_org_update(organization_id: int, body: OrgIn,
                        db: Session = Depends(db_session),u:dict=Depends(current_user)):
    roles(u, 'PLATFORM_ADMIN')
    if body.organization_type not in ('UNIVERSITY', 'APARTMENT_OPERATOR'):
        fail('Неверный тип организации')
    if not row(db, 'SELECT id FROM dorm_booking.organizations WHERE id=:id', id=organization_id):
        fail('Организация не найдена', 404)
    fields = clean_org_requisites(body)
    ensure_unique_organization_inn(db, fields['inn'], organization_id)
    try:
        db.execute(text('''UPDATE dorm_booking.organizations SET
            name=:name, short_name=:short, organization_type=:type, city=:city,
            inn=:inn,kpp=:kpp,ogrn=:ogrn,contact_phone=:contact_phone,
            contact_email=:contact_email,website_url=:website_url WHERE id=:id'''),
            dict(id=organization_id,name=body.name.strip(),short=body.short_name.strip(),
                 type=body.organization_type,city=(body.city or '').strip() or None,**fields))
        log(db,u,'ORGANIZATION_UPDATED','organizations',organization_id,
            'Редактирование данных организации')
        db.commit()
        return {'ok':True}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


# Table names in these errors are shown as readable object categories, never SQL.
ORG_DEPENDENCY_LABELS = {
    'partner_applications':'заявки партнёров', 'partner_invitations':'согласования партнёров',
    'university_bed_transfers':'переданные койко-места', 'university_transfer_booking_pauses':'приостановки передачи',
    'users':'пользователи', 'buildings':'общежития', 'bookings':'бронирования',
    'beds':'койко-места', 'floors':'этажи', 'rooms':'комнаты',
    'blocks':'блоки', 'faculties':'факультеты', 'tariffs':'тарифы', 'booking_rules':'правила бронирования',
    'booking_fee_policies':'настройки комиссии', 'booking_fee_tiers':'ступени комиссии',
    'guest_accesses':'гостевые разрешения', 'quota_pools':'количественные пулы',
    'quota_slots':'слоты пулов', 'media_files':'загруженные файлы',
    'notifications':'уведомления', 'comfort_categories':'категории комфортности',
    'amenity_definitions':'характеристики', 'amenity_values':'значения характеристик',
    'tariff_seasons':'тарифные сезоны', 'tariff_season_months':'месяцы сезонов',
}


@app.delete('/api/platform/organizations/{organization_id}')
def platform_org_delete(organization_id: int,
                        db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u, 'PLATFORM_ADMIN')
    current = row(db, """SELECT id,short_name FROM dorm_booking.organizations
        WHERE id=:id FOR UPDATE""", id=organization_id)
    if not current:
        fail('Организация не найдена', 404)
    if scalar(db, """SELECT EXISTS(SELECT 1 FROM dorm_booking.users WHERE organization_id=:org
        AND role='ORG_ADMIN' AND deleted_at IS NULL)""", org=organization_id):
        fail('Нельзя удалить организацию, пока в ней есть администраторы. Сначала удалите всех администраторов, включая заблокированных.',409)
    try:
        if scalar(db, "SELECT EXISTS(SELECT 1 FROM dorm_booking.university_bed_transfers WHERE owner_id=:org OR recipient_id=:org)",org=organization_id):
            fail('Сначала завершите передачу койко-мест и урегулируйте действующие бронирования.',409)
        if not scalar(db, "SELECT to_regprocedure('dorm_booking.purge_organization_v85(bigint,bigint)') IS NOT NULL"):
            fail('Выполните SQL-миграцию v8.5 для полного удаления организаций',503)
        revoke_organization_sessions(db,organization_id)
        result=scalar(db, 'SELECT dorm_booking.purge_organization_v85(:org,:actor)',
                      org=organization_id,actor=u['id']) or {}
        if isinstance(result,str):
            result=json.loads(result)
        media_paths=result.pop('media_paths',[]) or []
        private_keys=result.pop('private_media_keys',[]) or []
        log(db,u,'ORGANIZATION_DELETED','organizations',organization_id,
            'Организация полностью удалена: '+current['short_name'],result)
        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)
    # Files are outside PostgreSQL. Remove only unreferenced, application-owned files
    # after COMMIT; storage failure must not pretend the DB deletion was rolled back.
    failures=0
    for relative in set(media_paths):
        try:
            if scalar(db, """SELECT EXISTS(SELECT 1 FROM dorm_booking.media_files WHERE relative_path=:p OR relative_path=:alt
                UNION ALL SELECT 1 FROM dorm_booking.organizations WHERE brand_logo_url=:p OR brand_logo_url=:alt)""",
                p=relative,alt=relative.removeprefix('/media/') if relative.startswith('/media/') else '/media/'+relative):
                continue
            key=s3_storage.object_key(relative)
            if key and key.startswith(f'organizations/{organization_id}/'):
                s3_storage.delete(key)
            elif re.fullmatch(r'(?:/media/)?uploads/[0-9a-f]{32}\.webp',relative):
                target=(MEDIA_DIR / relative.removeprefix('/media/')).resolve()
                if target.is_relative_to((MEDIA_DIR/'uploads').resolve()):
                    target.unlink(missing_ok=True)
        except Exception:
            failures+=1
            db.rollback()
            logging.getLogger('dorm_booking.storage').exception('Organization media cleanup failed: org=%s',organization_id)
    for key in set(private_keys):
        try:
            if not re.fullmatch(rf'(?:local/)?private/roommates/{organization_id}/[0-9a-f]{{32}}\.jpg',key):
                continue
            if not scalar(db,'SELECT EXISTS(SELECT 1 FROM dorm_booking.roommate_profiles WHERE photo_key=:key)',key=key):
                s3_storage.roommate_delete(key)
        except Exception:
            failures+=1
            db.rollback()
            logging.getLogger('dorm_booking.storage').exception('Organization private media cleanup failed: org=%s',organization_id)
    if failures:
        log(db,u,'ORGANIZATION_MEDIA_CLEANUP_FAILED','organizations',organization_id,
            'Не все файлы удалены из хранилища',{'failed_files':failures})
        db.commit()
    return {'ok':True,'id':organization_id,**result,'storage_cleanup_failures':failures}


@app.get('/api/platform/admins')
def platform_admin_list(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'PLATFORM_ADMIN')
    return rows(db,"""SELECT a.id,a.organization_id,a.login,a.last_name,a.first_name,
           a.middle_name,a.status,o.short_name AS organization_name,o.name AS full_organization_name,
           o.status AS organization_status,admin_stats.admin_count,
           (admin_stats.admin_count=1) AS is_last_admin,
           (admin_stats.admin_count=1 AND o.status='INACTIVE') AS can_delete_last_admin,
           (admin_stats.active_admin_count=1 AND a.status='ACTIVE') AS is_last_active_admin
           FROM dorm_booking.users a
           JOIN dorm_booking.organizations o ON o.id=a.organization_id
           JOIN LATERAL (SELECT count(*)::INTEGER AS admin_count,
                 count(*) FILTER (WHERE x.status='ACTIVE')::INTEGER AS active_admin_count
               FROM dorm_booking.users x WHERE x.organization_id=a.organization_id
                 AND x.role='ORG_ADMIN' AND x.deleted_at IS NULL) admin_stats ON TRUE
           WHERE a.role='ORG_ADMIN' AND a.deleted_at IS NULL
           ORDER BY o.short_name,a.last_name,a.id""")


class PlatformAdminStatusIn(BaseModel):
    status: str


@app.put('/api/platform/admins/{user_id}/status')
def platform_admin_status(user_id:int, body:PlatformAdminStatusIn,
                          db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'PLATFORM_ADMIN')
    if body.status not in ('ACTIVE','BLOCKED'):
        fail('Допустимый статус администратора: ACTIVE или BLOCKED',422)
    # Serialize all administrator mutations of the same organization.
    org = row(db, '''SELECT o.id,o.status FROM dorm_booking.organizations o
        JOIN dorm_booking.users a ON a.organization_id=o.id
        WHERE a.id=:id AND a.role='ORG_ADMIN' AND a.deleted_at IS NULL
        FOR UPDATE OF o''', id=user_id)
    if not org:
        fail('Администратор организации не найден',404)
    target = row(db, '''SELECT id,organization_id,login,status FROM dorm_booking.users
        WHERE id=:id AND role='ORG_ADMIN' AND deleted_at IS NULL FOR UPDATE''', id=user_id)
    if not target:
        fail('Администратор организации не найден',404)
    if target['status'] == body.status:
        return {'ok':True,'unchanged':True}
    if body.status == 'BLOCKED' and target['status'] == 'ACTIVE' and org['status']=='ACTIVE':
        active_count = scalar(db, """SELECT count(*) FROM dorm_booking.users
            WHERE organization_id=:org AND role='ORG_ADMIN'
              AND status='ACTIVE' AND deleted_at IS NULL""", org=org['id'])
        if int(active_count or 0) <= 1:
            fail('Нельзя заблокировать последнего активного администратора действующей организации. Сначала отключите организацию или назначьте другого активного администратора.',409)
    try:
        db.execute(text('UPDATE dorm_booking.users SET status=:status,updated_at=now() WHERE id=:id AND organization_id=:org'),
                   {'status': body.status, 'id': user_id, 'org':target['organization_id']})
        if body.status == 'BLOCKED':
            revoke_user_sessions(db,user_id)
        log(db,u,'ORG_ADMIN_STATUS_CHANGED','users',user_id,
            f"Статус администратора {target['login']} изменён",
            {'before': target['status'], 'after': body.status},
            org_id=target['organization_id'])
        db.commit()
        return {'ok':True}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


@app.delete('/api/platform/admins/{user_id}')
def platform_admin_delete(user_id:int, db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'PLATFORM_ADMIN')
    # Preserve the row for audit/booking FKs. ARCHIVED_ADMIN grants no permissions.
    org = row(db, '''SELECT o.id,o.status FROM dorm_booking.organizations o
        JOIN dorm_booking.users a ON a.organization_id=o.id
        WHERE a.id=:id AND a.role='ORG_ADMIN' AND a.deleted_at IS NULL
        FOR UPDATE OF o''', id=user_id)
    if not org:
        fail('Администратор организации не найден',404)
    current = row(db, '''SELECT id,organization_id,login,status
        FROM dorm_booking.users
        WHERE id=:id AND role='ORG_ADMIN' AND deleted_at IS NULL FOR UPDATE''', id=user_id)
    if not current:
        fail('Администратор организации не найден',404)
    admin_count = scalar(db, """SELECT count(*) FROM dorm_booking.users
        WHERE organization_id=:org AND role='ORG_ADMIN' AND deleted_at IS NULL""", org=org['id'])
    active_count = scalar(db, """SELECT count(*) FROM dorm_booking.users
        WHERE organization_id=:org AND role='ORG_ADMIN'
          AND status='ACTIVE' AND deleted_at IS NULL""", org=org['id'])
    is_last_admin = int(admin_count or 0) == 1
    if org['status']=='ACTIVE' and (is_last_admin or
            (current['status']=='ACTIVE' and int(active_count or 0) <= 1)):
        fail('Нельзя удалить последнего администратора действующей организации. Сначала отключите организацию или назначьте другого активного администратора.',409)

    # bed_periods.existing_user_id has a composite FK (id, organization_id).
    # Keep the organization ID if needed by historical references; otherwise
    # detach so this archived row does not block deletion of an empty organization.
    has_tenant_reference = bool(scalar(db, """SELECT EXISTS (
        SELECT 1 FROM dorm_booking.bed_periods
        WHERE existing_user_id=:id AND organization_id=:org)""",
        id=user_id,org=org['id']))
    archived_login = f'archived_org_admin_{user_id}_{secrets.token_hex(6)}'
    try:
        revoke_user_sessions(db,user_id)
        db.execute(text('''UPDATE dorm_booking.users SET
            organization_id=:archived_org, role='ARCHIVED_ADMIN',status='BLOCKED',
            deleted_at=now(),archived_login=login,login=:archived_login,updated_at=now()
            WHERE id=:id AND deleted_at IS NULL'''),
            {'archived_org':org['id'] if has_tenant_reference else None,
             'archived_login':archived_login, 'id':user_id})
        log(db,u,'ORG_ADMIN_DELETED','users',user_id,
            'Администратор исключён из организации; вход заблокирован, исторический ID сохранён',
            {'deleted_admin_login':current['login'],'organization_id':org['id'],
             'history_identity_preserved':True,'account_blocked':True,
             'archived_user_id':user_id,'tenant_reference_preserved':has_tenant_reference},
            org_id=org['id'])
        db.commit()
        return {'ok':True,'id':user_id,'deleted':True,'history_identity_preserved':True,
                'detached_from_organization':not has_tenant_reference}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)

class PlatformOrganizationStatus(BaseModel):
    status: str
    reason: Optional[str] = None


@app.put('/api/platform/organizations/{organization_id}/status')
def platform_organization_status(organization_id:int, body:PlatformOrganizationStatus,
                                 db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'PLATFORM_ADMIN')
    if body.status not in ('ACTIVE','INACTIVE'):
        fail('Допустимый статус организации: ACTIVE или INACTIVE')
    existing=row(db,'SELECT id,status FROM dorm_booking.organizations WHERE id=:id FOR UPDATE',id=organization_id)
    if not existing:
        fail('Организация не найдена',404)
    if body.status=='INACTIVE' and not (body.reason or '').strip():
        fail('Укажите причину отключения организации для журнала действий',422)
    if body.status=='ACTIVE' and existing['status']!='ACTIVE':
        active_admins=scalar(db, """SELECT count(*) FROM dorm_booking.users
            WHERE organization_id=:org AND role='ORG_ADMIN' AND status='ACTIVE'
              AND deleted_at IS NULL""", org=organization_id)
        if not active_admins:
            fail('Перед включением организации создайте или разблокируйте хотя бы одного администратора.',409)
    try:
        db.execute(text('UPDATE dorm_booking.organizations SET status=:s WHERE id=:id'),
                   {'s':body.status,'id':organization_id})
        if body.status == 'INACTIVE':
            revoke_organization_sessions(db,organization_id)
        if body.status=='ACTIVE':
            db.execute(text('''UPDATE dorm_booking.platform_support_sessions
                SET ended_at=now() WHERE organization_id=:id AND ended_at IS NULL'''),
                {'id':organization_id})
        log(db,u,'ORGANIZATION_STATUS_CHANGED','organizations',organization_id,
            (body.reason or body.status).strip(),
            {'before':existing['status'],'after':body.status,'active_bookings_preserved':True},
            org_id=organization_id)
        db.commit()
        return {'ok':True}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)



class PlatformSupportEnter(BaseModel):
    reason: str = Field(min_length=10,max_length=500)


@app.post('/api/platform/organizations/{organization_id}/support-enter')
def platform_support_enter(organization_id:int, body:PlatformSupportEnter,
                           request:Request, response:Response,db:Session=Depends(db_session),
                           u:dict=Depends(current_user)):
    roles(u,'PLATFORM_ADMIN')
    target=row(db, "SELECT id,status,name FROM dorm_booking.organizations WHERE id=:id FOR UPDATE",
               id=organization_id)
    if not target:
        fail('Организация не найдена',404)
    if target['status']!='INACTIVE':
        fail('Режим поддержки доступен только для отключённой организации',409)
    if len(body.reason.strip()) < 10:
        fail('Укажите содержательную причину сопровождения: не менее 10 символов',422)
    # One live support context per platform administrator. Revoking a prior
    # context prevents an old cookie from being used against another org.
    db.execute(text('''UPDATE dorm_booking.platform_support_sessions
       SET ended_at=now() WHERE actor_user_id=:actor AND ended_at IS NULL'''),
       {'actor':u['id']})
    token=secrets.token_urlsafe(48)
    token_hash=hashlib.sha256(token.encode()).hexdigest()
    db.execute(text('''INSERT INTO dorm_booking.platform_support_sessions
       (token_hash,actor_user_id,organization_id,target_organization_id,reason,expires_at)
       VALUES (:token,:actor,:org,:org,:reason,now()+INTERVAL '4 hours')'''),
       {'token':token_hash,'actor':u['id'],'org':organization_id,'reason':body.reason.strip()})
    log(db,u,'PLATFORM_SUPPORT_ENTER','organizations',organization_id,
        'Вход в отключённую организацию для сопровождения',
        {'reason':body.reason.strip()},org_id=organization_id)
    db.commit()
    identity=getattr(request.state,'auth_identity',None) or {}
    if not identity.get('session_id') or not identity.get('csrf_token'):
        fail('Сессия устарела. Войдите снова.',401)
    set_auth_cookies(response,u,identity['session_id'],identity['csrf_token'],
                     support_token=token,max_age=min(SESSION_TTL,14400))
    return {'ok':True,'organization_id':organization_id,'organization_name':target['name']}


@app.post('/api/platform/support/exit')
def platform_support_exit(request:Request,response:Response,db:Session=Depends(db_session)):
    cookie=request.cookies.get(COOKIE)
    if not cookie:
        fail('Требуется вход в систему',401)
    try:
        identity=serializer.loads(cookie,max_age=SESSION_TTL)
    except (BadSignature,SignatureExpired):
        fail('Сессия недействительна',401)
    if not isinstance(identity,dict) or not identity.get('session_id') or not identity.get('csrf_token'):
        fail('Сессия устарела. Войдите снова.',401)
    actor_id=int(identity['id'])
    if not scalar(db, '''SELECT 1 FROM dorm_booking.auth_sessions
        WHERE user_id=:id AND session_hash=:hash AND revoked_at IS NULL AND expires_at>now()''',
        id=actor_id,hash=session_token_hash(identity['session_id'])):
        fail('Сессия завершена. Войдите снова.',401)
    u=row(db,'SELECT * FROM dorm_booking.users WHERE id=:id',id=actor_id)
    if not u or u['role']!='PLATFORM_ADMIN' or u['status']!='ACTIVE':
        fail('Недостаточно прав',403)
    if identity.get('password_stamp')!=hashlib.sha256((u.get('password_hash') or '').encode()).hexdigest()[:24]:
        fail('Сессия устарела',401)
    request.state.audit_actor={k:u.get(k) for k in ('id','login','role','organization_id')}
    request.state.audit_auth_context='authenticated'
    support_token=identity.get('platform_support_token')
    if support_token:
        token_hash=hashlib.sha256(str(support_token).encode()).hexdigest()
        support=row(db, '''UPDATE dorm_booking.platform_support_sessions
           SET ended_at=now() WHERE token_hash=:token AND actor_user_id=:actor
           AND ended_at IS NULL RETURNING target_organization_id''',token=token_hash,actor=u['id'])
        if support:
            log(db,u,'PLATFORM_SUPPORT_EXIT','organizations',support['target_organization_id'],
                'Завершена работа в режиме сопровождения',org_id=support['target_organization_id'])
    db.commit()
    set_auth_cookies(response,u,identity['session_id'],identity['csrf_token'])
    return {'ok':True}

class AmenityChangeDecision(BaseModel):
    status: str
    review_note: Optional[str] = Field(default=None, max_length=2000)


@app.get('/api/platform/amenity-requests')
def platform_amenity_change_requests(status:Optional[str]=None,
        db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'PLATFORM_ADMIN')
    if status and status not in ('PENDING','APPROVED','REJECTED'):
        fail('Неизвестный статус заявки',422)
    params={}
    where=''
    if status:
        where='WHERE r.status=:status'
        params['status']=status
    return rows(db, """SELECT r.id,r.organization_id_snapshot AS organization_id,
        r.organization_short_name_snapshot AS organization_short_name,
        r.submitted_by_user_id_snapshot AS submitted_by_user_id,
        r.submitted_by_login_snapshot AS submitted_by_login,
        r.submitted_by_name_snapshot AS submitted_by_name,
        r.name,r.amenity_group,r.status,r.review_note,
        r.reviewed_by_user_id_snapshot AS reviewed_by_user_id,
        r.reviewed_by_login_snapshot AS reviewed_by_login,
        r.reviewed_by_name_snapshot AS reviewed_by_name,
        r.created_at,r.reviewed_at,r.created_amenity_id
        FROM dorm_booking.amenity_change_requests r
        LEFT JOIN dorm_booking.organizations o ON o.id=r.organization_id
        """+where+""" ORDER BY CASE r.status WHEN 'PENDING' THEN 0 WHEN 'REJECTED' THEN 1 ELSE 2 END,
        r.created_at DESC,r.id DESC""", **params)


@app.put('/api/platform/amenity-requests/{request_id}')
def platform_decide_amenity_change_request(request_id:int,body:AmenityChangeDecision,
        db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'PLATFORM_ADMIN')
    if body.status not in ('APPROVED','REJECTED'):
        fail('Допустимое решение: APPROVED или REJECTED',422)
    note=(body.review_note or '').strip()
    if body.status=='REJECTED' and not note:
        fail('Для отклонения заявки обязательно укажите причину',422)
    try:
        request=row(db, """SELECT * FROM dorm_booking.amenity_change_requests
            WHERE id=:id FOR UPDATE""", id=request_id)
        if not request:
            fail('Заявка на характеристику не найдена',404)
        if request['status']!='PENDING':
            fail('Заявка уже рассмотрена. Обновите список, чтобы увидеть актуальное решение.',409)
        amenity_id=None
        if body.status=='APPROVED':
            org_id=request.get('organization_id')
            if not org_id or not row(db,'SELECT id FROM dorm_booking.organizations WHERE id=:id',id=org_id):
                fail('Организация, подавшая заявку, уже удалена. Нельзя добавить характеристику в её справочник.',409)
            existing=row(db, """SELECT id,is_active,amenity_group FROM dorm_booking.amenity_definitions
                WHERE (organization_id=:org OR organization_id IS NULL)
                  AND lower(btrim(name))=lower(btrim(:name))
                ORDER BY CASE WHEN organization_id=:org THEN 0 ELSE 1 END LIMIT 1 FOR UPDATE""",
                org=org_id,name=request['name'])
            if existing:
                if existing['amenity_group'] != request['amenity_group']:
                    fail('Характеристика с таким названием уже существует в другой группе. Проверьте общий справочник.',409)
                amenity_id=existing['id']
                if not existing['is_active']:
                    db.execute(text('UPDATE dorm_booking.amenity_definitions SET is_active=true WHERE id=:id'),
                               {'id':amenity_id})
            else:
                code='SYS_AMENITY_'+secrets.token_hex(12).upper()
                amenity_id=scalar(db, """INSERT INTO dorm_booking.amenity_definitions
                    (organization_id,code,name,amenity_group)
                    VALUES (:org,:code,:name,:grp) RETURNING id""",
                    org=org_id,code=code,name=request['name'],grp=request['amenity_group'])
                generated_code=f'SYS_AMENITY_{amenity_id}'
                if scalar(db, '''SELECT 1 FROM dorm_booking.amenity_definitions
                    WHERE organization_id=:org AND lower(code)=lower(:code)''',
                    org=org_id,code=generated_code):
                    generated_code='SYS_AMENITY_'+secrets.token_hex(12).upper()
                db.execute(text('UPDATE dorm_booking.amenity_definitions SET code=:code WHERE id=:id'),
                           {'code':generated_code,'id':amenity_id})
        reviewer_name=' '.join(str(u.get(k) or '').strip() for k in ('last_name','first_name','middle_name')).strip()
        db.execute(text("""UPDATE dorm_booking.amenity_change_requests SET
            status=:status,reviewed_by_user_id=:reviewer,reviewed_by_user_id_snapshot=:reviewer_snapshot,
            reviewed_by_login_snapshot=:reviewer_login,reviewed_by_name_snapshot=:reviewer_name,
            review_note=:note,created_amenity_id=:amenity,reviewed_at=now(),updated_at=now()
            WHERE id=:id"""),
            {'status':body.status,'reviewer':u['id'],'reviewer_snapshot':u['id'],
             'reviewer_login':u.get('login') or '', 'reviewer_name':reviewer_name,
             'note':note or None,'amenity':amenity_id,'id':request_id})
        log(db,u,'AMENITY_CHANGE_REQUEST_REVIEWED','amenity_change_requests',request_id,
            'Заявка на характеристику '+('одобрена' if body.status=='APPROVED' else 'отклонена'),
            {'status':body.status,'organization_id':request['organization_id_snapshot'],
             'amenity_id':amenity_id,'review_note':note or None},
            org_id=request['organization_id_snapshot'])
        db.commit()
        return {'ok':True,'id':request_id,'status':body.status,'amenity_id':amenity_id}
    except HTTPException:
        db.rollback()
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


# System reference codes are stable DB contract values. Only their Russian labels are editable.
# The same registry powers web forms, Excel imports and generated templates.
# Only these display labels are subject to organization proposals and platform edits.
REFERENCE_REVIEWABLE = frozenset({
    'citizenship_category', 'education_basis', 'occupant_category', 'study_status',
    'building_type', 'amenity_group', 'organization_type',
})
REFERENCE_FIXED = frozenset({'gender', 'building_layout', 'inventory_status',
                             'structure_status', 'booking_status'})
REFERENCE_VISIBLE = REFERENCE_REVIEWABLE | REFERENCE_FIXED

REFERENCE_DEFINITIONS = {
    'citizenship_category': ('Гражданство', [('RUSSIAN', 'Российское'), ('FOREIGN', 'Иностранное'), ('ANY', 'Любое')]),
    'education_basis': ('Основа обучения', [('BUDGET', 'Бюджетная'), ('PAID', 'Платная')]),
    'occupant_category': ('Категория проживающего', [('ANY', 'Все студенты'), ('BUDGET', 'Бюджетная основа'), ('PAID', 'Платная основа'), ('GUEST', 'Гость')]),
    'study_status': ('Статус обучения', [('STUDYING', 'Обучается'), ('GRADUATED', 'Завершил обучение'), ('EXPELLED', 'Отчислен'), ('INACTIVE', 'Не обучается')]),
    'gender': ('Пол проживающего', [('MALE', 'Мужской'), ('FEMALE', 'Женский')]),
    'gender_policy': ('Ограничение по полу', [('ANY', 'Без ограничений'), ('MALE', 'Мужчины'), ('FEMALE', 'Женщины')]),
    'building_layout': ('Планировка общежития', [('CORRIDOR', 'Коридорная'), ('BLOCK', 'Блочная'), ('MIXED', 'Смешанная')]),
    'building_type': ('Тип здания', [('DORMITORY', 'Общежитие'), ('APARTMENT', 'Апартаменты')]),
    'inventory_mode': ('Тип количественного пула', [('VIRTUAL', 'Виртуальный'), ('PHYSICAL', 'Физический')]),
    'billing_unit': ('Единица оплаты', [('MONTH', 'Месяц'), ('DAY', 'Сутки')]),
    'amenity_group': ('Группа оснащения', [('FURNITURE', 'Мебель'), ('PERSONAL_KIT', 'Личные принадлежности'), ('HALLWAY', 'Коридор'), ('KITCHEN', 'Кухня'), ('BATHROOM', 'Санузел'), ('INFRASTRUCTURE', 'Инфраструктура'), ('OTHER', 'Прочее')]),
    'inventory_status': ('Состояние койко-места', [('DRAFT', 'Черновик'), ('ACTIVE', 'Активно'), ('INACTIVE', 'Неактивно'), ('ARCHIVED', 'В архиве')]),
    'structure_status': ('Состояние помещений', [('ACTIVE', 'Активно'), ('INACTIVE', 'Неактивно')]),
    'tariff_status': ('Состояние тарифа', [('ACTIVE', 'Действующий'), ('INACTIVE', 'Архивный')]),
    'booking_fee_mode': ('Модель стоимости бронирования', [('FIXED', 'Фиксированная сумма'), ('TARIFF_MULTIPLIER', 'Тариф с коэффициентом'), ('TARIFF_TIERS', 'Диапазоны тарифов')]),
    'booking_mode': ('Способ бронирования', [('EXACT_BED', 'Конкретное койко-место'), ('QUOTA', 'Количественный пул')]),
    'booking_status': ('Статус бронирования', [('PENDING_ADMIN', 'На рассмотрении'), ('CONFIRMED', 'Подтверждено'), ('CANCELLED', 'Отменено'), ('CANCELLED_BY_ADMIN', 'Отменено администратором'), ('COMPLETED', 'Завершено'), ('NO_SHOW', 'Неявка')]),
    'organization_type': ('Тип организации', [('UNIVERSITY', 'Университет'), ('APARTMENT_OPERATOR', 'Оператор проживания')]),
    'quota_status': ('Статус количественного пула', [('ACTIVE', 'Опубликован'), ('INACTIVE', 'Неактивен')]),
    'user_status': ('Статус пользователя', [('PENDING', 'Ожидает первого входа'), ('ACTIVE', 'Активен'), ('BLOCKED', 'Заблокирован')]),
}


def reference_options(db: Session, organization_id: Optional[int] = None):
    """Return shared fixed codes plus organization-scoped approved additions.

    Custom values are visible in their organization's reference directory, but
    *not* selectable by business forms until a corresponding SQL/backend domain
    extension is introduced. Existing booking constraints must never be bypassed.
    """
    overrides = {(r['dictionary_code'], r['value_code']): r['label_ru'] for r in rows(db,
        'SELECT dictionary_code,value_code,label_ru FROM dorm_booking.reference_value_labels')}
    status_domains = {'study':'study_status','inventory':'inventory_status','structure':'structure_status',
                      'tariff':'tariff_status','booking':'booking_status','quota':'quota_status','user':'user_status'}
    for item in status_catalog(db):
        key=status_domains.get(item.get('domain'))
        if key:
            overrides[(key,item['code'])]=item['label_ru']
    additional = {}
    if organization_id is not None:
        for item in rows(db, """SELECT dictionary_code,value_code,label_ru
            FROM dorm_booking.organization_reference_values
            WHERE organization_id=:org AND is_active=true
            ORDER BY id""", org=organization_id):
            additional.setdefault(item['dictionary_code'], []).append({
                'code': item['value_code'], 'label': item['label_ru'],
                'is_selectable': False, 'organization_only': True,
            })
    return [{'code': key, 'name': title, 'scope': 'PLATFORM',
             'values': [{'code': code, 'label': overrides.get((key, code), label),
                         'is_selectable': True}
                        for code, label in values] + additional.get(key, [])}
            for key, (title, values) in REFERENCE_DEFINITIONS.items()]


def reference_input_values(db: Session, key: str):
    """Accept current Russian labels, known historic Russian labels and legacy codes."""
    data = {code.upper(): code for code, _ in REFERENCE_DEFINITIONS[key][1]}
    for dictionary in reference_options(db):
        if dictionary['code'] == key:
            data.update({value['label'].strip().upper(): value['code'] for value in dictionary['values']})
            break
    return data


@app.get('/api/references')
def get_reference_dictionaries(db: Session=Depends(db_session), u:dict=Depends(current_user)):
    roles(u, 'ORG_ADMIN', 'PLATFORM_ADMIN')
    return reference_options(db, u['organization_id'] if u['role']=='ORG_ADMIN' else None)


class ReferenceLabelUpdate(BaseModel):
    label: str = Field(min_length=2, max_length=150)


@app.put('/api/platform/references/{dictionary_code}/{value_code}')
def update_reference_label(dictionary_code: str, value_code: str, body: ReferenceLabelUpdate,
                           db: Session=Depends(db_session), u: dict=Depends(current_user)):
    roles(u, 'PLATFORM_ADMIN')
    fail('Редактирование существующих системных значений отключено. Новые значения добавляются по заявкам организаций.', 403)


class ReferenceChangeRequestIn(BaseModel):
    dictionary_code: str
    proposed_label: str = Field(min_length=2, max_length=150)
    comment: str = Field(min_length=10, max_length=500)


@app.get('/api/admin/reference-requests')
def admin_reference_requests(db: Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    return rows(db, """SELECT dictionary_code,proposed_label,comment,status,review_note,
       created_at,reviewed_at FROM dorm_booking.reference_change_requests
       WHERE organization_id=:org AND request_type='ADD'
       ORDER BY created_at DESC,id DESC LIMIT 200""",org=oid)


@app.post('/api/admin/reference-requests',status_code=201)
def admin_request_reference_change(body:ReferenceChangeRequestIn,
        db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    if u.get('platform_support_mode'):
        fail('В режиме сопровождения заявки на справочники запрещены',403)
    definition=REFERENCE_DEFINITIONS.get(body.dictionary_code)
    if body.dictionary_code not in REFERENCE_REVIEWABLE or not definition:
        fail('Для этого справочника заявки на добавление значений недоступны',403)
    label=body.proposed_label.strip()
    reason=body.comment.strip()
    if len(label)<2 or not re.search(r'[А-Яа-яЁё]',label):
        fail('Укажите название нового значения на русском языке',422)
    if len(reason)<10:
        fail('Описание причины должно содержать не менее 10 символов',422)
    existing_labels=[x['label'].casefold() for x in reference_options(db,oid)
                     if x['code']==body.dictionary_code for x in x['values']]
    if label.casefold() in existing_labels:
        fail('Такое значение уже существует в справочнике организации',409)
    if scalar(db,"""SELECT 1 FROM dorm_booking.reference_change_requests
       WHERE organization_id=:org AND dictionary_code=:dict AND request_type='ADD'
         AND lower(btrim(proposed_label))=lower(:label) AND status='PENDING'""",
       org=oid,dict=body.dictionary_code,label=label):
        fail('Заявка с таким названием уже находится на рассмотрении',409)
    try:
        rid=scalar(db,"""INSERT INTO dorm_booking.reference_change_requests
           (organization_id,requested_by_user_id,dictionary_code,value_code,
            proposed_label,comment,request_type)
           VALUES (:org,:actor,:dict,'',:label,:comment,'ADD') RETURNING id""",
           org=oid,actor=u['id'],dict=body.dictionary_code,label=label,comment=reason)
        log(db,u,'REFERENCE_ADD_REQUESTED','reference_change_requests',rid,
            details={'dictionary_code':body.dictionary_code,'proposed_label':label})
        db.commit()
        return {'ok':True,'status':'PENDING'}
    except SQLAlchemyError as exc:
        db.rollback();raise wrap_db_error(exc)


@app.get('/api/platform/reference-requests')
def platform_reference_requests(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'PLATFORM_ADMIN')
    return rows(db,"""SELECT r.id,r.dictionary_code,r.proposed_label,r.comment,
       r.status,r.review_note,r.created_at,r.reviewed_at,o.short_name AS organization_name,
       usr.login AS requested_by_login
       FROM dorm_booking.reference_change_requests r
       JOIN dorm_booking.organizations o ON o.id=r.organization_id
       JOIN dorm_booking.users usr ON usr.id=r.requested_by_user_id
       WHERE r.request_type='ADD'
       ORDER BY CASE WHEN r.status='PENDING' THEN 0 ELSE 1 END,r.created_at DESC LIMIT 500""")


class ReferenceDecisionIn(BaseModel):
    status: str
    review_note: Optional[str] = Field(default=None,max_length=500)


@app.post('/api/platform/reference-requests/{request_id}/decision')
def platform_reference_request_decision(request_id:int,body:ReferenceDecisionIn,
     db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'PLATFORM_ADMIN')
    if body.status not in ('APPROVED','REJECTED'):
        fail('Выберите решение: одобрить или отклонить',422)
    if body.status=='REJECTED' and not (body.review_note or '').strip():
        fail('Укажите причину отклонения',422)
    try:
        item=row(db,"""SELECT * FROM dorm_booking.reference_change_requests
            WHERE id=:id FOR UPDATE""",id=request_id)
        if not item:fail('Заявка не найдена',404)
        if item['status']!='PENDING':fail('Решение по заявке уже принято',409)
        if item['request_type']!='ADD':
            fail('Старые заявки на переименование не могут быть одобрены: существующие значения неизменяемы',409)
        if item['dictionary_code'] not in REFERENCE_REVIEWABLE:
            fail('Добавлять значения в этот справочник запрещено',403)
        if body.status=='APPROVED':
            # A stable internal code is assigned only after moderation. Codes are
            # organization-scoped; built-in codes and DB constraints stay intact.
            proposed=item['proposed_label'].strip()
            if scalar(db,"""SELECT 1 FROM dorm_booking.organization_reference_values
                WHERE organization_id=:org AND dictionary_code=:dict
                  AND lower(btrim(label_ru))=lower(:label)""",
                org=item['organization_id'],dict=item['dictionary_code'],label=proposed):
                fail('Такое значение уже добавлено в справочник этой организации',409)
            shared = next(d for d in reference_options(db)
                          if d['code']==item['dictionary_code'])
            if any(proposed.casefold()==entry['label'].casefold()
                   for entry in shared['values']):
                fail('Такое значение уже есть в общем справочнике',409)
            new_code=f"ORG_{item['organization_id']}_{request_id}"
            db.execute(text("""INSERT INTO dorm_booking.organization_reference_values
                (organization_id,dictionary_code,value_code,label_ru,created_from_request_id)
                VALUES (:org,:dict,:code,:label,:request)"""),
                {'org':item['organization_id'],'dict':item['dictionary_code'],
                 'code':new_code,'label':proposed,'request':request_id})
        db.execute(text("""UPDATE dorm_booking.reference_change_requests
           SET status=:status,review_note=:note,reviewed_by_user_id=:actor,reviewed_at=now()
           WHERE id=:id"""), {'status':body.status,'note':(body.review_note or '').strip() or None,
                                'actor':u['id'],'id':request_id})
        log(db,u,'REFERENCE_ADD_REVIEWED','reference_change_requests',request_id,
            details={'decision':body.status,'dictionary_code':item['dictionary_code'],
                     'organization_id':item['organization_id']})
        db.commit()
        return {'ok':True,'status':body.status}
    except HTTPException:
        db.rollback();raise
    except SQLAlchemyError as exc:
        db.rollback();raise wrap_db_error(exc)


def _excel_attachment(filename: str, fallback: str) -> str:
    from urllib.parse import quote
    return f"attachment; filename=\"{fallback}\"; filename*=UTF-8''{quote(filename, safe='')}"


def _registry_filename(filename: str) -> str:
    titles = {'bed_registry.xlsx':'Реестр_койко-мест', 'room_registry.xlsx':'Реестр_помещений',
              'tariff_registry.xlsx':'Реестр_тарифов', 'user_registry.xlsx':'Реестр_пользователей_и_бронирований',
              'users.xlsx':'Реестр_пользователей_и_бронирований'}
    stamp = datetime.now(ZoneInfo('Europe/Moscow')).strftime('%d.%m.%Y_%H-%M')
    return f"{titles[filename]}_{stamp}.xlsx"


def _export_xlsx_response(sheet_name: str, headers: list[str], records: list[list[Any]],
                          filename: str, metadata: list[tuple[str, Any]],
                          extra_sheets: Optional[list[tuple[str, list[str], list[list[Any]]]]] = None,
                          header_layout: Optional[dict[str, Any]] = None):
    """Create a styled XLSX response with a separate sheet describing its filters.

    ``header_layout`` is used for grouped/two-row headers. It contains ``top_row``,
    ``bottom_row`` and optional ``merges``/``center_columns``. Data then starts on
    row 3 and the first two rows are frozen. A native Excel AutoFilter is omitted
    for that sheet because merged multi-level headers are not a valid AutoFilter
    header row in Excel.
    """
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.formatting.rule import FormulaRule
    from openpyxl.utils import get_column_letter

    book = Workbook()
    header_fill = PatternFill('solid', fgColor='263655')

    def excel_safe_value(value):
        """openpyxl cannot serialize timezone-aware datetime/time values.

        DB timestamps are converted to the application's Moscow display time,
        then made timezone-naive for Excel. Dates and already-naive values stay
        unchanged.
        """
        if isinstance(value, datetime):
            if value.tzinfo is not None:
                return value.astimezone(ZoneInfo('Europe/Moscow')).replace(tzinfo=None)
            return value
        if isinstance(value, datetime_time) and value.tzinfo is not None:
            return value.replace(tzinfo=None)
        return value

    def add_data_sheet(sheet, sheet_headers, sheet_records, layout=None):
        if layout:
            sheet.append(layout.get('top_row') or [])
            sheet.append(layout.get('bottom_row') or [])
            for merged_range in layout.get('merges') or []:
                sheet.merge_cells(merged_range)
            data_start_row = 3
        else:
            sheet.append(sheet_headers)
            data_start_row = 2
        for values in sheet_records:
            sheet.append([excel_safe_value(value) for value in values])
            for cell in sheet[sheet.max_row]:
                if isinstance(cell.value, str) and cell.data_type == "f":
                    cell.data_type = "s"
        sheet.freeze_panes = 'A3' if layout else 'A2'
        sheet.sheet_view.showGridLines = False
        if not layout:
            sheet.auto_filter.ref = f'A1:{get_column_letter(max(1, len(sheet_headers)))}{max(1, len(sheet_records) + 1)}'
        header_row_count = 2 if layout else 1
        for row_number in range(1, header_row_count + 1):
            for cell in sheet[row_number]:
                cell.fill = header_fill
                cell.font = Font(color='FFFFFF', bold=True)
                cell.alignment = Alignment(
                    horizontal='center' if layout else 'general',
                    vertical='bottom' if layout and row_number == 1 else 'center',
                    wrap_text=True,
                )
        if layout:
            sheet.row_dimensions[1].height = 22
            sheet.row_dimensions[2].height = 28
            for hidden_column in layout.get('hidden_columns') or []:
                sheet.column_dimensions[get_column_letter(int(hidden_column))].hidden = True
            for rule in layout.get('conditional_formatting') or []:
                sheet.conditional_formatting.add(
                    rule['range'],
                    FormulaRule(formula=[rule['formula']],
                                fill=PatternFill('solid', fgColor=rule.get('fill_color', 'FFD1D5DB'))),
                )
            # Materialize the initial highlight too: file previews and readers that
            # do not evaluate conditional formatting still display non-applicable tariffs.
            for row_number, column in layout.get('gray_cells') or []:
                cell = sheet.cell(row=row_number, column=column)
                cell.fill = PatternFill('solid', fgColor='FFD1D5DB')
                if row_number == 2:
                    cell.font = Font(color='263655', bold=True)
            for column in layout.get('center_columns') or []:
                for row_number in range(data_start_row, sheet.max_row + 1):
                    sheet.cell(row=row_number, column=int(column)).alignment = Alignment(horizontal='center', vertical='center')
        else:
            sheet.row_dimensions[1].height = 34
        for index, header in enumerate(sheet_headers, 1):
            sample = [str(header)] + [str(record[index - 1]) for record in sheet_records[:150]
                                      if index - 1 < len(record) and record[index - 1] is not None]
            if layout and index in (layout.get('compact_columns') or []):
                sheet.column_dimensions[get_column_letter(index)].width = 8
            else:
                sheet.column_dimensions[get_column_letter(index)].width = max(
                    14, min(38, max(map(len, sample), default=14) + 2))

    sheet = book.active
    sheet.title = sheet_name
    add_data_sheet(sheet, headers, records, header_layout)
    if header_layout and header_layout.get('bed_building_lookup'):
        from openpyxl.workbook.defined_name import DefinedName
        lookup = book.create_sheet('Справочник мест')
        lookup.append(['ID койко-места', 'ID общежития'])
        for pair in header_layout['bed_building_lookup']:
            lookup.append(pair)
        name = DefinedName('BedBuildingLookup', attr_text=f"'Справочник мест'!$A$2:$B${lookup.max_row}")
        if hasattr(book.defined_names, 'add'):
            book.defined_names.add(name)
        else:
            book.defined_names.append(name)
        lookup.sheet_state = 'hidden'
    for extra_name, extra_headers, extra_records in (extra_sheets or []):
        extra = book.create_sheet(str(extra_name)[:31])
        add_data_sheet(extra, extra_headers, extra_records)

    info = book.create_sheet('Параметры')
    info.append(['Параметр', 'Значение'])
    for key, value in metadata:
        if key == 'Организация ID':
            continue
        info.append([key, '' if value is None else str(value)])
    info.freeze_panes = 'A2'
    info.sheet_view.showGridLines = False
    info.column_dimensions['A'].width = 28
    info.column_dimensions['B'].width = 72
    for cell in info[1]:
        cell.fill = header_fill
        cell.font = Font(color='FFFFFF', bold=True)
    for row in info.iter_rows(min_row=2):
        row[0].font = Font(bold=True, color='263655')
        row[1].alignment = Alignment(wrap_text=True, vertical='top')

    stream = io.BytesIO()
    book.save(stream)
    return Response(
        content=stream.getvalue(),
        media_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        headers={
            'Content-Disposition': _excel_attachment(_registry_filename(filename), filename),
            'X-Export-Count': str(len(records)),
            'Access-Control-Expose-Headers': 'X-Export-Count, Content-Disposition',
            'Cache-Control': 'private, no-store',
        },
    )


def _export_status_label(value: Optional[str], labels: dict[str, str]) -> str:
    return labels.get(str(value or '').upper(), value or '')


def _export_reference_labels(db: Session, organization_id: int) -> dict[str, dict[str, str]]:
    return {
        item['code']: {value['code']: value['label'] for value in item.get('values', [])}
        for item in reference_options(db, organization_id)
    }


@app.get('/api/admin/exports/beds')
def export_bed_registry(
    building_id: Optional[int] = None,
    floor_number: Optional[int] = None,
    category_id: Optional[int] = None,
    gender_policy: Optional[str] = None,
    status: Optional[str] = None,
    occupancy: Optional[str] = None,
    db: Session = Depends(db_session),
    u: dict = Depends(current_user),
):
    """Export the physical bed registry; 1C reconciliation uses the original two-sheet report."""
    org_id = org_admin(u)
    if status and status not in ('DRAFT', 'ACTIVE', 'INACTIVE', 'ARCHIVED'):
        fail('Неизвестный статус койко-места')
    if gender_policy and gender_policy not in ('ANY', 'MALE', 'FEMALE'):
        fail('Неизвестное ограничение по полу')
    if occupancy and occupancy not in BED_OCCUPANCY_LABELS:
        fail('Неизвестный статус занятости')

    active_tariffs = rows(db, """SELECT t.tariff_number,t.building_id
        FROM dorm_booking.tariffs t WHERE t.organization_id=:org AND t.status='ACTIVE'
          AND t.tariff_number IS NOT NULL ORDER BY t.tariff_number""", org=org_id)
    tariff_building_map = {int(t['tariff_number']): int(t['building_id']) for t in active_tariffs}
    tariff_numbers = sorted(tariff_building_map)
    tariff_count = len(tariff_numbers)

    items = rows(db, f"""SELECT b.id AS bed_id, b.bed_number, b.status AS bed_status,
        r.id AS room_id, r.room_number, r.capacity, r.status AS room_status,
        r.comfort_category_id, cc.name AS category_name,
        f.floor_number, f.status AS floor_status,
        bl.name AS block_name, bl.status AS block_status,
        bu.id AS building_id, bu.name AS building_name, bu.code AS building_code,
        dorm_booking.effective_bed_gender_policy(b.id) AS effective_gender_policy,
        COALESCE((SELECT jsonb_agg(jsonb_build_object(
            'tariff_number', tariff.tariff_number)
            ORDER BY tariff.tariff_number, tariff.id)
          FROM (
            SELECT DISTINCT t.id, t.tariff_number
            FROM (
              SELECT l.tariff_id FROM dorm_booking.bed_tariff_links l
                WHERE l.organization_id=b.organization_id AND l.bed_id=b.id
              UNION
              SELECT b.tariff_id WHERE b.tariff_id IS NOT NULL
            ) linked
            JOIN dorm_booking.tariffs t ON t.id=linked.tariff_id
              AND t.organization_id=b.organization_id AND t.status='ACTIVE'
          ) tariff), '[]'::jsonb) AS tariffs,
        (SELECT pb.pool_id FROM dorm_booking.quota_pool_beds pb
          WHERE pb.organization_id=b.organization_id AND pb.bed_id=b.id) AS pool_id,
        (SELECT qp.name FROM dorm_booking.quota_pool_beds pb
          JOIN dorm_booking.quota_pools qp ON qp.id=pb.pool_id
          WHERE pb.organization_id=b.organization_id AND pb.bed_id=b.id) AS pool_name,
        state.occupancy_status, occupancy_owner.login AS occupancy_login, occupancy_owner.booking_offset_amount
      FROM dorm_booking.beds b
      JOIN dorm_booking.rooms r ON r.id=b.room_id AND r.organization_id=b.organization_id
      JOIN dorm_booking.floors f ON f.id=r.floor_id AND f.organization_id=r.organization_id
      JOIN dorm_booking.buildings bu ON bu.id=r.building_id AND bu.organization_id=r.organization_id
      LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id AND bl.organization_id=r.organization_id
      LEFT JOIN dorm_booking.comfort_categories cc
        ON cc.id=r.comfort_category_id AND cc.organization_id=r.organization_id
      CROSS JOIN LATERAL (SELECT {admin_occupancy_sql(BED_OCCUPANCY_STATUS_SQL)} AS occupancy_status) state
      LEFT JOIN LATERAL (
        SELECT occupant.login,bk_owner.booking_offset_amount
        FROM dorm_booking.bed_periods bp_owner
        LEFT JOIN dorm_booking.bookings bk_owner
          ON bk_owner.bed_period_id=bp_owner.id
         AND bk_owner.organization_id=bp_owner.organization_id
        LEFT JOIN dorm_booking.users occupant
          ON occupant.id=CASE
              WHEN bp_owner.period_type='EXISTING_OCCUPANCY' THEN bp_owner.existing_user_id
              WHEN bp_owner.period_type='BOOKING' THEN bk_owner.person_user_id
              ELSE NULL END
         AND occupant.organization_id=bp_owner.organization_id
        WHERE bp_owner.bed_id=b.id AND bp_owner.organization_id=b.organization_id
          AND bp_owner.status='ACTIVE'
          AND bp_owner.check_out_date>{BED_OCCUPANCY_TODAY_SQL}
        ORDER BY CASE
          WHEN bp_owner.period_type='EXISTING_OCCUPANCY'
            AND bp_owner.check_in_date<={BED_OCCUPANCY_TODAY_SQL} THEN 1
          WHEN bp_owner.period_type='BOOKING' AND bk_owner.status='CONFIRMED'
            {admin_group_arrival_condition('bp_owner','bk_owner')}
          WHEN bp_owner.period_type='MAINTENANCE'
            AND bp_owner.check_in_date<={BED_OCCUPANCY_TODAY_SQL} THEN 2
          WHEN bp_owner.period_type='BOOKING' AND bk_owner.status='PENDING_ADMIN' THEN 3
          WHEN bp_owner.period_type='BOOKING' AND bk_owner.status='CONFIRMED' THEN 4
          WHEN bp_owner.period_type='EXISTING_OCCUPANCY' THEN 4
          WHEN bp_owner.period_type='BOOKING' AND bk_owner.id IS NULL THEN 2
          ELSE 99 END,
          bp_owner.check_in_date DESC, bp_owner.id DESC
        LIMIT 1
      ) occupancy_owner ON TRUE
      WHERE b.organization_id=:org
        AND (CAST(:building_id AS BIGINT) IS NULL OR bu.id=:building_id)
        AND (CAST(:floor_number AS INTEGER) IS NULL OR f.floor_number=:floor_number)
        AND (CAST(:category_id AS BIGINT) IS NULL OR r.comfort_category_id=:category_id)
        AND (CAST(:gender_policy AS VARCHAR) IS NULL OR dorm_booking.effective_bed_gender_policy(b.id)=:gender_policy)
        AND (CAST(:status AS VARCHAR) IS NULL OR b.status=:status)
        AND (CAST(:occupancy AS VARCHAR) IS NULL OR state.occupancy_status=:occupancy)
      ORDER BY bu.name, f.floor_number, bl.name NULLS FIRST, r.room_number, b.bed_number, b.id""",
      org=org_id, building_id=building_id, floor_number=floor_number,
      category_id=category_id, gender_policy=gender_policy, status=status, occupancy=occupancy)

    bed_status = {'DRAFT': 'Черновик', 'ACTIVE': 'Активно', 'INACTIVE': 'Неактивно', 'ARCHIVED': 'В архиве'}
    structure_status = {'ACTIVE': 'Активно', 'INACTIVE': 'Неактивно'}
    gender_labels = {'ANY': 'Без ограничений', 'MALE': 'Мужской', 'FEMALE': 'Женский'}
    records = []
    for item in items:
        tariff_items = item.get('tariffs') or []
        if isinstance(tariff_items, str):
            try:
                tariff_items = json.loads(tariff_items)
            except (TypeError, ValueError):
                tariff_items = []
        assigned_tariff_numbers = set()
        for tariff in tariff_items:
            try:
                if tariff.get('tariff_number') is not None:
                    assigned_tariff_numbers.add(int(tariff['tariff_number']))
            except (TypeError, ValueError):
                continue
        tariff_matrix = [1 if number in assigned_tariff_numbers else 0
                         for number in tariff_numbers]
        occupancy_login = (item.get('occupancy_login') or '') if item.get('occupancy_status') in (
            'RESERVED', 'OCCUPIED') else ''
        records.append([
            item['bed_id'], item['building_name'], item['floor_number'], item.get('block_name') or '',
            item['room_number'], item['capacity'], item.get('category_name') or '', item['bed_number'],
            gender_labels.get(item.get('effective_gender_policy'), 'Без ограничений'), *tariff_matrix,
            bed_status.get(item.get('bed_status'), item.get('bed_status') or ''), item['room_id'],
            BED_OCCUPANCY_LABELS[item['occupancy_status']],
            occupancy_login,
            structure_status.get(item.get('room_status'), item.get('room_status') or ''),
            structure_status.get(item.get('floor_status'), item.get('floor_status') or ''),
            structure_status.get(item.get('block_status'), item.get('block_status') or '') if item.get('block_status') else '',
            item.get('pool_id') or '', item.get('pool_name') or '', item.get('booking_offset_amount'),
        ])

    filters = [
        ('Организация ID', org_id), ('Общежитие ID', building_id or 'Все'),
        ('Этаж', floor_number if floor_number is not None else 'Все'),
        ('Категория ID', category_id or 'Все'), ('Ограничение по полу', gender_labels.get(gender_policy, 'Любое')),
        ('Статус', bed_status.get(status, 'Все статусы')), ('Занятость', BED_OCCUPANCY_LABELS.get(occupancy, 'Любая')),
        ('Сформировано', datetime.now(ZoneInfo('Europe/Moscow')).strftime('%d.%m.%Y %H:%M')),
    ]
    log(db, u, 'EXPORT_BED_REGISTRY', 'beds', None,
        'Выгрузка реестра койко-мест в Excel', {'count': len(records), 'filters': {
            'building_id': building_id, 'floor_number': floor_number, 'category_id': category_id,
            'gender_policy': gender_policy, 'status': status, 'occupancy': occupancy}})
    db.commit()
    from openpyxl.utils import get_column_letter

    headers_before_tariffs = ['ID койко-места', 'Общежитие', 'Этаж', 'Блок', 'Номер комнаты',
        'Вместимость', 'Категория комфортности', 'Номер койко-места', 'Пол']
    headers_after_tariffs = ['Статус койко-места', 'ID комнаты', 'Занятость', 'Логин',
        'Статус комнаты', 'Статус этажа', 'Статус блока', 'ID пула', 'Название пула', 'Сумма взаимозачёта, руб.']
    tariff_headers = [f'Тариф {number}' for number in tariff_numbers]
    headers = headers_before_tariffs + tariff_headers + headers_after_tariffs

    if not tariff_count:
        return _export_xlsx_response('Места', headers, records, 'bed_registry.xlsx', filters)

    top_row = headers_before_tariffs + (
        ['Тариф'] + [None] * (tariff_count - 1) if tariff_count else []
    ) + headers_after_tariffs
    bottom_row = ([None] * len(headers_before_tariffs)
        + list(tariff_numbers)
        + [None] * len(headers_after_tariffs))

    merges = [f'{get_column_letter(index)}1:{get_column_letter(index)}2'
        for index in range(1, len(headers_before_tariffs) + 1)]
    after_start = len(headers_before_tariffs) + tariff_count + 1
    merges.extend(f'{get_column_letter(index)}1:{get_column_letter(index)}2'
        for index in range(after_start, after_start + len(headers_after_tariffs)))
    if tariff_count > 1:
        tariff_start = len(headers_before_tariffs) + 1
        tariff_end = tariff_start + tariff_count - 1
        merges.append(f'{get_column_letter(tariff_start)}1:{get_column_letter(tariff_end)}1')

    tariff_columns = list(range(len(headers_before_tariffs) + 1,
                                 len(headers_before_tariffs) + tariff_count + 1))
    # When the export contains exactly one dormitory, tint its whole tariff
    # columns (including the second header row); for mixed exports, tint cells
    # row-by-row so each bed is compared with its own dormitory.
    header_building_id = building_id
    if header_building_id is None and items:
        building_ids = {item.get('building_id') for item in items if item.get('building_id') is not None}
        if len(building_ids) == 1:
            header_building_id = next(iter(building_ids))
    conditional_rules = []
    gray_cells = []
    for offset, number in enumerate(tariff_numbers):
        tariff_building_id = tariff_building_map[number]
        tariff_column = len(headers_before_tariffs) + offset + 1
        tariff_letter = get_column_letter(tariff_column)
        gray_cells.extend((idx, tariff_column) for idx, item in enumerate(items, 3)
                          if item['building_id'] != tariff_building_id)
        if records:
            conditional_rules.append({
                'range': f'{tariff_letter}3:{tariff_letter}{len(records) + 2}',
                'formula': f'IFERROR(VLOOKUP($A3,BedBuildingLookup,2,FALSE)<>{tariff_building_id},FALSE)',
                'fill_color': 'FFD1D5DB',
            })
            conditional_rules.append({
                'range': f'{tariff_letter}3:{tariff_letter}{len(records) + 2}',
                'formula': f'IFERROR(VLOOKUP($A3,BedBuildingLookup,2,FALSE)={tariff_building_id},FALSE)',
                'fill_color': 'FFFFFFFF',
            })
        if header_building_id is not None:
            if int(header_building_id) != tariff_building_id:
                gray_cells.append((2, tariff_column))
            conditional_rules.append({
                'range': f'{tariff_letter}2:{tariff_letter}2',
                'formula': f'{int(header_building_id)}<>{tariff_building_id}',
                'fill_color': 'FFD1D5DB',
            })
    header_layout = {
        'top_row': top_row,
        'bottom_row': bottom_row,
        'merges': merges,
        'compact_columns': tariff_columns,
        'center_columns': tariff_columns,
        'bed_building_lookup': [(item['bed_id'],item['building_id']) for item in items],
        'conditional_formatting': conditional_rules,
        'gray_cells': gray_cells,
    }
    return _export_xlsx_response('Места', headers, records, 'bed_registry.xlsx', filters,
                                 header_layout=header_layout)


@app.get('/api/admin/exports/rooms')
def export_room_registry(
    building_id: Optional[int] = None,
    floor_number: Optional[int] = None,
    status: Optional[str] = None,
    db: Session = Depends(db_session),
    u: dict = Depends(current_user),
):
    """Export rooms with their current physical inventory counts."""
    org_id = org_admin(u)
    if status and status not in ('ACTIVE', 'INACTIVE'):
        fail('Неизвестный статус комнаты')
    items = rows(db, """SELECT r.id AS room_id, bu.id AS building_id, bu.name AS building_name,
        f.floor_number, bl.id AS block_id, bl.name AS block_name, r.room_number, r.capacity,
        cc.name AS category_name, COALESCE(r.gender_policy,'ANY') AS gender_policy,
        r.status AS room_status,
        COUNT(DISTINCT b.id) FILTER (WHERE b.status <> 'ARCHIVED')::INTEGER AS beds_total,
        COUNT(DISTINCT b.id) FILTER (WHERE b.status = 'ACTIVE')::INTEGER AS beds_published,
        COUNT(DISTINCT b.id) FILTER (WHERE b.status <> 'ARCHIVED' AND EXISTS(
          SELECT 1 FROM dorm_booking.bed_periods bp WHERE bp.bed_id=b.id AND bp.status='ACTIVE'
            AND bp.check_in_date <= (now() AT TIME ZONE 'Europe/Moscow')::date
            AND bp.check_out_date > (now() AT TIME ZONE 'Europe/Moscow')::date))::INTEGER AS beds_occupied
      FROM dorm_booking.rooms r
      JOIN dorm_booking.buildings bu ON bu.id=r.building_id AND bu.organization_id=r.organization_id
      JOIN dorm_booking.floors f ON f.id=r.floor_id AND f.organization_id=r.organization_id
      LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id AND bl.organization_id=r.organization_id
      LEFT JOIN dorm_booking.comfort_categories cc
        ON cc.id=r.comfort_category_id AND cc.organization_id=r.organization_id
      LEFT JOIN dorm_booking.beds b ON b.room_id=r.id AND b.organization_id=r.organization_id
      WHERE r.organization_id=:org
        AND (CAST(:building_id AS BIGINT) IS NULL OR bu.id=:building_id)
        AND (CAST(:floor_number AS INTEGER) IS NULL OR f.floor_number=:floor_number)
        AND (CAST(:status AS VARCHAR) IS NULL OR r.status=:status)
      GROUP BY r.id,bu.id,bu.name,f.floor_number,bl.id,bl.name,cc.name
      ORDER BY bu.name,f.floor_number,bl.name NULLS FIRST,r.room_number,r.id""",
      org=org_id, building_id=building_id, floor_number=floor_number, status=status)
    gender_labels = {'ANY': 'Без ограничений', 'MALE': 'Мужчины', 'FEMALE': 'Женщины'}
    structure_status = {'ACTIVE': 'Активна', 'INACTIVE': 'Неактивна'}
    records = [[item['room_id'], item['building_id'], item['building_name'], item['floor_number'],
        item.get('block_id') or '', item.get('block_name') or '', item['room_number'], item['capacity'],
        item.get('category_name') or '', gender_labels.get(item.get('gender_policy'), 'Без ограничений'),
        structure_status.get(item.get('room_status'), item.get('room_status') or ''),
        item.get('beds_total') or 0, item.get('beds_published') or 0, item.get('beds_occupied') or 0]
        for item in items]
    metadata = [('Организация ID', org_id), ('Общежитие ID', building_id or 'Все'),
        ('Этаж', floor_number if floor_number is not None else 'Все'),
        ('Статус комнаты', structure_status.get(status, 'Все статусы')),
        ('Сформировано', datetime.now(ZoneInfo('Europe/Moscow')).strftime('%d.%m.%Y %H:%M')),]
    log(db, u, 'EXPORT_ROOM_REGISTRY', 'rooms', None,
        'Выгрузка реестра помещений в Excel', {'count': len(records), 'filters': {
            'building_id': building_id, 'floor_number': floor_number, 'status': status}})
    db.commit()
    headers = ['ID комнаты', 'ID общежития', 'Общежитие', 'Этаж', 'ID блока', 'Блок',
        'Номер комнаты', 'Вместимость', 'Категория комфортности', 'Пол', 'Статус комнаты',
        'Всего койко-мест', 'Опубликовано', 'Занято сейчас']
    return _export_xlsx_response('Помещения', headers, records, 'room_registry.xlsx', metadata)


@app.get('/api/admin/exports/tariffs')
def export_tariff_registry(
    building_id: Optional[int] = None,
    category_id: Optional[int] = None,
    status: Optional[str] = None,
    billing_unit: Optional[str] = None,
    db: Session = Depends(db_session),
    u: dict = Depends(current_user),
):
    """Export tariff definitions for the current organization only."""
    org_id = org_admin(u)
    if status and status != 'ACTIVE':
        fail('В выгрузку включаются только действующие тарифы', 422)
    if billing_unit and billing_unit not in ('MONTH', 'DAY'):
        fail('Неизвестная единица оплаты')
    items = rows(db, """SELECT t.id AS tariff_id, t.tariff_number, bu.id AS building_id,
        bu.name AS building_name, cc.id AS category_id, cc.name AS category_name,
        t.room_capacity, t.amount, t.billing_unit, t.occupant_category,
        t.citizenship_category, t.season_id, ts.name AS season_name, t.status AS tariff_status
      FROM dorm_booking.tariffs t
      JOIN dorm_booking.buildings bu ON bu.id=t.building_id AND bu.organization_id=t.organization_id
      JOIN dorm_booking.comfort_categories cc
        ON cc.id=t.comfort_category_id AND cc.organization_id=t.organization_id
      LEFT JOIN dorm_booking.tariff_seasons ts ON ts.id=t.season_id AND ts.organization_id=t.organization_id
      WHERE t.organization_id=:org
        AND (CAST(:building_id AS BIGINT) IS NULL OR bu.id=:building_id)
        AND (CAST(:category_id AS BIGINT) IS NULL OR cc.id=:category_id)
        AND t.status='ACTIVE'
        AND (CAST(:billing_unit AS VARCHAR) IS NULL OR t.billing_unit=:billing_unit)
      ORDER BY bu.name,cc.name,t.room_capacity,t.tariff_number,t.id""",
      org=org_id, building_id=building_id, category_id=category_id,
      billing_unit=billing_unit)
    labels = _export_reference_labels(db, org_id)
    billing_labels = {'MONTH': 'Месяц', 'DAY': 'Сутки'}
    tariff_status = {'ACTIVE': 'Действующий', 'INACTIVE': 'Архивный'}
    records = [[item['tariff_id'], item.get('tariff_number') or '', item['building_name'],
        item['building_id'], item['category_name'], item['category_id'], item['room_capacity'],
        item['amount'], billing_labels.get(item.get('billing_unit'), item.get('billing_unit') or ''),
        labels.get('occupant_category', {}).get(item.get('occupant_category'), item.get('occupant_category') or ''),
        labels.get('citizenship_category', {}).get(item.get('citizenship_category'), item.get('citizenship_category') or ''),
        item.get('season_name') or 'Круглогодичный', item.get('season_id') or '',
        tariff_status.get(item.get('tariff_status'), item.get('tariff_status') or '')]
        for item in items]
    metadata = [('Организация ID', org_id), ('Общежитие ID', building_id or 'Все'),
        ('Категория ID', category_id or 'Все'), ('Статус тарифа', 'Действующий'),
        ('Единица оплаты', billing_labels.get(billing_unit, 'Любая')),
        ('Сформировано', datetime.now(ZoneInfo('Europe/Moscow')).strftime('%d.%m.%Y %H:%M')),]
    log(db, u, 'EXPORT_TARIFF_REGISTRY', 'tariffs', None,
        'Выгрузка реестра тарифов в Excel', {'count': len(records), 'filters': {
            'building_id': building_id, 'category_id': category_id,
            'status': 'ACTIVE', 'billing_unit': billing_unit}})
    db.commit()
    headers = ['ID тарифа', 'Номер тарифа', 'Общежитие', 'ID общежития', 'Категория комфортности',
        'ID категории', 'Вместимость комнаты', 'Стоимость', 'Единица оплаты',
        'Категория проживающего', 'Гражданство', 'Сезон', 'ID сезона', 'Статус тарифа']
    return _export_xlsx_response('Тарифы', headers, records, 'tariff_registry.xlsx', metadata)


@app.get('/api/admin/exports/users')
def export_user_registry(
    role: Optional[str] = None,
    status: Optional[str] = None,
    has_bookings: Optional[str] = None,
    booking_from: Optional[date] = None,
    booking_to: Optional[date] = None,
    db: Session = Depends(db_session),
    u: dict = Depends(current_user),
):
    """Export every non-deleted organization user and detailed booking dates."""
    org_id = org_admin(u)
    if role and role not in ('STUDENT', 'ORG_ADMIN', 'GUEST'):
        fail('Неизвестная роль пользователя')
    if status and status not in ('ACTIVE', 'PENDING', 'BLOCKED'):
        fail('Неизвестный статус учётной записи')
    if has_bookings and has_bookings not in ('YES', 'NO'):
        fail('Выберите корректное значение фильтра бронирований')
    if booking_from and booking_to and booking_from > booking_to:
        fail('Дата начала периода бронирования не может быть позже даты окончания')

    users = rows(db, """SELECT u.id,u.login,
        concat_ws(' ',u.last_name,u.first_name,u.middle_name) AS full_name,
        u.last_name,u.first_name,u.middle_name,u.email,u.phone,u.gender,u.role,
        u.citizenship_category,u.education_basis,u.study_status,
        u.study_start_date,u.study_end_date,u.faculty,u.education_program,
        u.course_number,u.education_level,u.study_form,u.group_name,u.student_ticket_number,
        u.selected_student_card,u.status,u.created_at,u.allowed_dormitory_group,
        COALESCE(bookings.booking_count,0)::INTEGER AS booking_count,
        COALESCE(bookings.booking_summary,'') AS booking_summary
      FROM dorm_booking.users u
      LEFT JOIN LATERAL (
        SELECT count(*)::INTEGER AS booking_count,
          string_agg(
            concat('№',bk.id,' · ',
              COALESCE(bp.check_in_date,qp.check_in_date)::TEXT,' — ',
              COALESCE(bp.check_out_date,qp.check_out_date)::TEXT,' · ',bk.status),
            '; ' ORDER BY bk.created_at DESC,bk.id DESC) AS booking_summary
        FROM dorm_booking.bookings bk
        LEFT JOIN dorm_booking.bed_periods bp ON bp.id=bk.bed_period_id
        LEFT JOIN dorm_booking.quota_slot_periods qp ON qp.id=bk.quota_slot_period_id
        WHERE bk.person_user_id=u.id
          AND (CAST(:booking_from AS DATE) IS NULL OR COALESCE(bp.check_in_date,qp.check_in_date)>=:booking_from)
          AND (CAST(:booking_to AS DATE) IS NULL OR COALESCE(bp.check_in_date,qp.check_in_date)<=:booking_to)
      ) bookings ON TRUE
      WHERE u.organization_id=:org AND u.deleted_at IS NULL
        AND (CAST(:role AS VARCHAR) IS NULL OR u.role=:role)
        AND (CAST(:status AS VARCHAR) IS NULL OR u.status=:status)
        AND (CAST(:has_bookings AS VARCHAR) IS NULL
          OR (CAST(:has_bookings AS VARCHAR)='YES' AND COALESCE(bookings.booking_count,0)>0)
          OR (CAST(:has_bookings AS VARCHAR)='NO' AND COALESCE(bookings.booking_count,0)=0))
      ORDER BY u.id DESC""", org=org_id, role=role, status=status,
      has_bookings=has_bookings, booking_from=booking_from, booking_to=booking_to)

    enrich_student_violations(db, users, org_id)
    user_ids = [int(item['id']) for item in users]
    bookings = []
    if user_ids:
        bookings = rows(db, """SELECT bk.id AS booking_id,u.id AS user_id,u.login,
          concat_ws(' ',u.last_name,u.first_name,u.middle_name) AS full_name,u.role,
          bk.booking_mode,
          CASE WHEN bk.status='CANCELLED' AND bk.cancelled_by_user_id IS NOT NULL
            THEN 'CANCELLED_BY_ADMIN' ELSE bk.status END AS booking_status,
          bk.created_at,COALESCE(bp.check_in_date,qp.check_in_date) AS check_in,
          COALESCE(bp.check_out_date,qp.check_out_date) AS check_out,
          bu.name AS building_name,f.floor_number,r.room_number,b.bed_number,
          pool.name AS pool_name,bk.booking_amount,bk.booking_offset_percent,bk.booking_offset_amount,bk.tariff_amount_snapshot
        FROM dorm_booking.bookings bk
        JOIN dorm_booking.users u ON u.id=bk.person_user_id
        LEFT JOIN dorm_booking.bed_periods bp ON bp.id=bk.bed_period_id
        LEFT JOIN dorm_booking.quota_slot_periods qp ON qp.id=bk.quota_slot_period_id
        LEFT JOIN dorm_booking.quota_slots qs ON qs.id=qp.slot_id
        LEFT JOIN dorm_booking.quota_pools pool ON pool.id=qs.pool_id
        LEFT JOIN dorm_booking.beds b ON b.id=bp.bed_id
        LEFT JOIN dorm_booking.rooms r ON r.id=b.room_id
        LEFT JOIN dorm_booking.floors f ON f.id=r.floor_id
        LEFT JOIN dorm_booking.buildings bu ON bu.id=COALESCE(r.building_id,pool.building_id)
          AND bu.organization_id=bk.organization_id
        WHERE u.organization_id=:org AND u.id=ANY(CAST(:user_ids AS BIGINT[]))
          AND (CAST(:booking_from AS DATE) IS NULL OR COALESCE(bp.check_in_date,qp.check_in_date)>=:booking_from)
          AND (CAST(:booking_to AS DATE) IS NULL OR COALESCE(bp.check_in_date,qp.check_in_date)<=:booking_to)
        ORDER BY u.last_name,u.first_name,bk.created_at DESC,bk.id DESC""",
          org=org_id, user_ids=user_ids, booking_from=booking_from, booking_to=booking_to)

    residence_records = []
    if user_ids:
        residences = rows(db, """SELECT p.id,p.existing_user_id,u.login,
            concat_ws(' ',u.last_name,u.first_name,u.middle_name) AS full_name,
            bu.name AS building_name,f.floor_number,r.room_number,b.bed_number,
            p.check_in_date,p.check_out_date,p.status,p.note
            FROM dorm_booking.bed_periods p JOIN dorm_booking.users u ON u.id=p.existing_user_id AND u.organization_id=p.organization_id
            JOIN dorm_booking.beds b ON b.id=p.bed_id AND b.organization_id=p.organization_id
            JOIN dorm_booking.rooms r ON r.id=b.room_id JOIN dorm_booking.floors f ON f.id=r.floor_id
            JOIN dorm_booking.buildings bu ON bu.id=r.building_id
            WHERE p.organization_id=:org AND p.period_type='EXISTING_OCCUPANCY'
              AND p.existing_user_id=ANY(CAST(:user_ids AS bigint[]))
              AND (CAST(:booking_from AS date) IS NULL OR p.check_in_date>=:booking_from)
              AND (CAST(:booking_to AS date) IS NULL OR p.check_in_date<=:booking_to)
            ORDER BY p.existing_user_id,p.check_in_date,p.id""",org=org_id,user_ids=user_ids,booking_from=booking_from,booking_to=booking_to)
        residence_records = [[r.get(k) for k in ('id','existing_user_id','login','full_name','building_name','floor_number','room_number','bed_number','check_in_date','check_out_date','status','note')] for r in residences]

    residence_by_user = {}
    today = datetime.now(ZoneInfo('Europe/Moscow')).date()
    for item in residence_records:
        if item[10] == 'ACTIVE' and item[8] and item[9] and str(item[8])[:10] <= today.isoformat() < str(item[9])[:10]:
            residence_by_user.setdefault(item[1], []).append(f"{item[4]} · комната {item[6]} · место {item[7]} · {item[8]} — {item[9]}")

    labels = _export_reference_labels(db, org_id)
    role_labels = {'STUDENT': 'Студент', 'ORG_ADMIN': 'Администратор организации', 'GUEST': 'Гость'}
    gender_labels = {'MALE': 'Мужской', 'FEMALE': 'Женский'}
    status_labels = {'ACTIVE': 'Активен', 'PENDING': 'Ожидает первого входа', 'BLOCKED': 'Заблокирован'}
    study_status_labels = {'STUDYING': 'Обучается', 'GRADUATED': 'Завершил обучение',
                           'EXPELLED': 'Отчислен', 'INACTIVE': 'Не обучается'}
    education_level_labels = {'BACHELOR': 'Бакалавриат', 'SPECIALIST': 'Специалитет',
        'MASTER': 'Магистратура', 'POSTGRADUATE': 'Аспирантура', 'RESIDENCY': 'Ординатура',
        'ASSISTANTSHIP': 'Ассистентура-стажировка', 'SECONDARY_VOCATIONAL': 'Среднее профессиональное'}
    study_form_labels = {'FULL_TIME': 'Очная', 'PART_TIME': 'Очно-заочная', 'EXTRAMURAL': 'Заочная'}
    user_records = []
    for item in users:
        count = int(item.get('booking_count') or 0)
        user_records.append([
            item['id'], item.get('login') or '', item.get('full_name') or '',
            item.get('email') or '', item.get('phone') or '', role_labels.get(item.get('role'), item.get('role') or ''),
            gender_labels.get(item.get('gender'), item.get('gender') or ''),
            labels.get('citizenship_category', {}).get(item.get('citizenship_category'), item.get('citizenship_category') or ''),
            labels.get('education_basis', {}).get(item.get('education_basis'), item.get('education_basis') or ''),
            study_status_labels.get(item.get('study_status'), item.get('study_status') or ''),
            item.get('study_start_date'), item.get('study_end_date'), item.get('faculty') or '',
            item.get('education_program') or '', item.get('course_number') or '',
            education_level_labels.get(item.get('education_level'), item.get('education_level') or ''),
            study_form_labels.get(item.get('study_form'), item.get('study_form') or ''),
            item.get('group_name') or '', item.get('student_ticket_number') or '',
            'Да' if item.get('selected_student_card') else 'Нет',
            status_labels.get(item.get('status'), item.get('status') or ''),
            item.get('created_at'), 'Да' if count else 'Нет', count, item.get('booking_summary') or '',
            'Да' if residence_by_user.get(item['id']) else 'Нет', '; '.join(residence_by_user.get(item['id'], [])),
            SETTLEMENT_GROUP_LABELS.get(item.get('allowed_dormitory_group'),'') if item.get('role')=='STUDENT' else '',
            item.get('violation_1'), item.get('violation_2'), item.get('violation_reason') or '',
        ])

    booking_status_labels = {
        'PENDING_ADMIN': 'Ожидает подтверждения', 'CONFIRMED': 'Подтверждено',
        'COMPLETED': 'Завершено', 'CANCELLED': 'Отменено пользователем',
        'CANCELLED_BY_ADMIN': 'Отменено администратором', 'NO_SHOW': 'Неявка',
    }
    booking_mode_labels = {'EXACT_BED': 'Конкретное место', 'QUOTA': 'Квота'}
    booking_records = [[
        item['booking_id'], item['user_id'], item.get('login') or '', item.get('full_name') or '',
        role_labels.get(item.get('role'), item.get('role') or ''),
        booking_mode_labels.get(item.get('booking_mode'), item.get('booking_mode') or ''),
        booking_status_labels.get(item.get('booking_status'), item.get('booking_status') or ''),
        item.get('created_at'), item.get('check_in'), item.get('check_out'),
        item.get('building_name') or '', item.get('floor_number') or '',
        item.get('room_number') or '', item.get('bed_number') or '', item.get('pool_name') or '',
        item.get('booking_amount'), item.get('tariff_amount_snapshot'), item.get('booking_offset_percent'), item.get('booking_offset_amount'),
    ] for item in bookings]

    metadata = [
        ('Организация ID', org_id), ('Роль', role_labels.get(role, 'Все роли')),
        ('Статус учётной записи', status_labels.get(status, 'Все статусы')),
        ('Наличие бронирований', {'YES': 'Есть', 'NO': 'Нет'}.get(has_bookings, 'Любое')),
        ('Бронирования с даты заезда', booking_from or 'Не ограничено'),
        ('Бронирования по дате заезда', booking_to or 'Не ограничено'),
        ('Сформировано', datetime.now(ZoneInfo('Europe/Moscow')).strftime('%d.%m.%Y %H:%M')),
    ]
    log(db, u, 'EXPORT_USER_REGISTRY', 'users', None,
        'Выгрузка реестра пользователей и бронирований', {
            'users_count': len(user_records), 'bookings_count': len(booking_records),
            'filters': {'role': role, 'status': status, 'has_bookings': has_bookings,
                        'booking_from': str(booking_from) if booking_from else None,
                        'booking_to': str(booking_to) if booking_to else None}})
    db.commit()
    user_headers = ['ID пользователя', 'Логин', 'ФИО', 'Электронная почта', 'Телефон', 'Роль', 'Пол',
        'Гражданство', 'Основа обучения', 'Статус обучения', 'Дата начала обучения',
        'Дата окончания обучения', 'Факультет', 'Программа обучения', 'Курс', 'Уровень образования',
        'Форма обучения', 'Группа', 'Номер студенческого билета', 'Выбранный билет',
        'Статус учётной записи', 'Дата создания учётной записи',
        'Есть бронирования', 'Количество бронирований', 'Бронирования и даты', 'Есть фактическое проживание (1С)', 'Текущий договор проживания (1С)', 'Доступные общежития', 'Нарушение №1', 'Нарушение №2', 'Причина']
    booking_headers = ['ID бронирования', 'ID пользователя', 'Логин', 'ФИО', 'Роль',
        'Тип бронирования', 'Статус заявки', 'Дата создания', 'Дата заезда', 'Дата выезда',
        'Общежитие', 'Этаж', 'Комната', 'Койко-место', 'Пул', 'Сумма бронирования',
        'Снимок тарифа', 'Взаимозачёт, %', 'Сумма взаимозачёта, руб.']
    return _export_xlsx_response('Пользователи', user_headers, user_records,
        'user_registry.xlsx', metadata,
        extra_sheets=[('Бронирования', booking_headers, booking_records),
            ('Проживание', ['ID периода','ID пользователя','Логин','ФИО','Общежитие','Этаж','Комната','Койко-место','Дата начала','Дата выезда','Статус периода','Договор / комментарий'], residence_records)])


@app.get('/api/admin/templates/{template_kind}')
def admin_reference_excel_template(template_kind: str, db: Session = Depends(db_session),
                                   u: dict = Depends(current_user)):
    """Build a live organization-scoped XLSX import template."""
    org_id = org_admin(u)
    if template_kind not in ('students', 'students_update', 'settlement_assignments', 'beds'):
        fail('Неизвестный тип шаблона Excel', 404)
    from openpyxl import Workbook
    from openpyxl.worksheet.datavalidation import DataValidation
    from openpyxl.styles import Font, PatternFill, Alignment
    from openpyxl.formatting.rule import FormulaRule
    from openpyxl.utils import get_column_letter

    book = Workbook()
    book.calculation.calcMode = 'auto'
    book.calculation.fullCalcOnLoad = True
    sheet = book.active
    sheet.title = {'students':'Студенты','students_update':'Обновление пользователей','settlement_assignments':'Назначения поселения','beds':'Места'}[template_kind]
    header_fill = PatternFill('solid', fgColor='263655')
    header_font = Font(color='FFFFFF', bold=True)
    data_start = 2
    tariff_columns = []
    tariffs = []
    buildings = []
    categories = []
    floors = []
    blocks = []

    if template_kind in ('students', 'students_update', 'settlement_assignments'):
        if template_kind == 'students':
            headers = ['Логин', 'Пароль', 'Фамилия', 'Имя', 'Отчество', 'Пол', 'Гражданство',
                'Основа обучения', 'Статус обучения', 'Дата начала обучения', 'Дата окончания обучения',
                'Льгота', 'Номер студенческого билета', 'Факультет', 'Программа обучения',
                'Курс', 'Уровень образования', 'Форма обучения', 'Группа']
        elif template_kind == 'students_update':
            headers = ['Логин', 'Номер студенческого билета', 'Фамилия', 'Имя', 'Отчество', 'Пол', 'Гражданство',
                'Основа обучения', 'Статус обучения', 'Дата начала обучения', 'Дата окончания обучения',
                'Льгота', 'Факультет', 'Программа обучения', 'Курс', 'Уровень образования', 'Форма обучения', 'Группа']
        else:
            headers = ['Логин', 'Номер студенческого билета', 'Доступные общежития',
                'Дата начала поселения', 'Дата окончания поселения', 'Нарушение №1', 'Нарушение №2', 'Причина']
        header_map = {title: index for index, title in enumerate(headers, 1)}
    else:
        categories = rows(db, '''SELECT id,name FROM dorm_booking.comfort_categories
            WHERE organization_id=:org AND is_active=true ORDER BY name''', org=org_id)
        buildings = rows(db, '''SELECT id,name,code,building_type FROM dorm_booking.buildings
            WHERE organization_id=:org ORDER BY name''', org=org_id)
        floors = rows(db, '''SELECT DISTINCT f.floor_number FROM dorm_booking.floors f
            WHERE f.organization_id=:org ORDER BY f.floor_number''', org=org_id)
        blocks = rows(db, '''SELECT DISTINCT name FROM dorm_booking.blocks
            WHERE organization_id=:org ORDER BY name''', org=org_id)
        building_types = {item.get('building_type') or 'DORMITORY' for item in buildings}
        building_title = {'DORMITORY':'Общежитие','APARTMENT':'Апартаменты'}.get(next(iter(building_types)), 'Здание') if len(building_types)==1 else 'Здание'
        tariffs = rows(db, '''SELECT t.tariff_number,t.building_id,t.status,t.room_capacity,t.id,
            b.name AS building_name,b.building_type,c.name AS category_name,
            t.amount,t.billing_unit,t.occupant_category,t.citizenship_category,t.season_id,ts.name AS season_name
            FROM dorm_booking.tariffs t
            JOIN dorm_booking.buildings b ON b.id=t.building_id AND b.organization_id=t.organization_id
            LEFT JOIN dorm_booking.comfort_categories c ON c.id=t.comfort_category_id
            LEFT JOIN dorm_booking.tariff_seasons ts ON ts.id=t.season_id AND ts.organization_id=t.organization_id
            WHERE t.organization_id=:org AND t.status='ACTIVE' AND t.tariff_number IS NOT NULL
            ORDER BY t.tariff_number,t.id''', org=org_id)
        before = [building_title, 'Этаж', 'Блок', 'Номер комнаты', 'Вместимость',
                  'Категория комфортности', 'Номер койко-места', 'Пол']
        after = ['Статус койко-места']
        if tariffs:
            data_start = 3
            tariff_start = len(before) + 1
            tariff_end = tariff_start + len(tariffs) - 1
            headers = before + ['Номера тарифов'] + [''] * (len(tariffs) - 1) + after
            sheet.append(headers)
            sheet.append([None] * len(before) + [int(item['tariff_number']) for item in tariffs] + [None])
            for col in range(1, len(before) + 1):
                sheet.merge_cells(start_row=1, start_column=col, end_row=2, end_column=col)
            sheet.merge_cells(start_row=1, start_column=tariff_start, end_row=1, end_column=tariff_end)
            status_col = tariff_end + 1
            sheet.merge_cells(start_row=1, start_column=status_col, end_row=2, end_column=status_col)
            tariff_columns = []
            for index, item in enumerate(tariffs):
                tariff_building_id = item.get('building_id') or next(
                    (building['id'] for building in buildings if building['name'] == item.get('building_name')), None)
                if tariff_building_id is None:
                    fail(f"Не удалось определить общежитие для тарифа №{item.get('tariff_number')}", 409)
                tariff_columns.append({'column': tariff_start + index,
                    'tariff_number': int(item['tariff_number']), 'building_id': int(tariff_building_id)})
            header_map = {title: index for index, title in enumerate(before, 1)}
            header_map['Статус койко-места'] = status_col
        else:
            headers = before + ['Номера тарифов'] + after
            header_map = {title: index for index, title in enumerate(headers, 1)}
            sheet.append(headers)

    if template_kind in ('students', 'students_update', 'settlement_assignments'):
        sheet.append(headers)
    last_row = data_start + MAX_IMPORT_ROWS - 1
    sheet.sheet_view.showGridLines = False
    sheet.row_dimensions[1].height = 32
    if template_kind == 'beds' and tariffs:
        sheet.row_dimensions[2].height = 24
        sheet.freeze_panes = 'A3'
        for col in range(1, sheet.max_column + 1):
            for row_number in (1, 2):
                cell = sheet.cell(row_number, col)
                cell.fill = header_fill
                cell.font = header_font
                cell.alignment = Alignment(horizontal='center', vertical='center', wrap_text=True)
        sheet['I1'].alignment = Alignment(horizontal='center', vertical='center')
    else:
        sheet.freeze_panes = 'A2'
        for col, title in enumerate(headers, 1):
            cell = sheet.cell(1, col)
            cell.font = header_font
            cell.fill = header_fill
            cell.alignment = Alignment(wrap_text=True, vertical='center', horizontal='center')
        sheet.row_dimensions[1].height = 36

    if template_kind in ('students', 'students_update', 'settlement_assignments'):
        widths = ([20, 22, 22, 22, 22, 16, 22, 22, 22, 18, 18, 30, 25, 26, 32, 10, 25, 20, 18]
                  if template_kind == 'students' else
                  [20, 25, 22, 22, 22, 16, 22, 22, 22, 18, 18, 30, 26, 32, 10, 25, 20, 18]
                  if template_kind == 'students_update' else [20, 25, 34, 22, 22, 19, 19, 62])
        for index, width in enumerate(widths, 1):
            sheet.column_dimensions[get_column_letter(index)].width = width
        for row_number in range(data_start, last_row + 1):
            sheet.cell(row_number, header_map['Номер студенческого билета']).number_format = '@'
            if 'Дата начала обучения' in header_map:
                sheet.cell(row_number, header_map['Дата начала обучения']).number_format = 'DD.MM.YYYY'
                sheet.cell(row_number, header_map['Дата окончания обучения']).number_format = 'DD.MM.YYYY'
            if 'Курс' in header_map:
                sheet.cell(row_number, header_map['Курс']).number_format = '0'
            if 'Дата начала поселения' in header_map:
                sheet.cell(row_number, header_map['Дата начала поселения']).number_format = 'DD.MM.YYYY'
                sheet.cell(row_number, header_map['Дата окончания поселения']).number_format = 'DD.MM.YYYY'
        sheet.auto_filter.ref = f'A1:{get_column_letter(len(headers))}{last_row}'
    else:
        widths = {building_title: 30, 'Этаж': 10, 'Блок': 18, 'Номер комнаты': 18,
                  'Вместимость': 13, 'Категория комфортности': 27, 'Номер койко-места': 20,
                  'Пол': 18, 'Номера тарифов': 25, 'Статус койко-места': 24}
        for title, col in header_map.items():
            if title in widths:
                sheet.column_dimensions[get_column_letter(col)].width = widths[title]
        if tariffs:
            for item in tariff_columns:
                sheet.column_dimensions[get_column_letter(item['column'])].width = 12
        else:
            sheet.auto_filter.ref = f'A1:{get_column_letter(len(headers))}{last_row}'
        for row_number in range(data_start, last_row + 1):
            sheet.cell(row_number, header_map['Номер койко-места']).number_format = '@'
            sheet.cell(row_number, header_map['Номер комнаты']).number_format = '@'

    instruction = book.create_sheet('Инструкция')
    instruction.column_dimensions['A'].width = 34
    instruction.column_dimensions['B'].width = 105
    instruction.append(['Поле / правило', 'Как заполнять'])
    required_budget_end = budget_study_end_required(db, org_id) if template_kind in ('students', 'students_update') else False
    if template_kind == 'students':
        guidance = [
            ('Добавление строки', f'Каждый студенческий билет указывайте отдельной строкой. Шаблон рассчитан на {MAX_IMPORT_ROWS} строк.'),
            ('Несколько билетов одного логина', 'Для всех строк одного логина укажите одинаковые пароль, ФИО, пол и гражданство. У каждой дополнительной строки должен быть свой уникальный номер студенческого билета. Учебные характеристики могут отличаться.'),
            ('Логин', 'Обязательное поле. Для существующего студенческого логина можно добавить ещё один билет.'),
            ('Пароль', 'Обязательное поле. От 12 до 128 символов. Для уже существующего логина используйте его текущий пароль.'),
            ('ФИО, пол, гражданство', 'Обязательные поля. Для всех билетов одного логина значения должны совпадать.'),
            ('Основа и статус обучения', 'Обязательные поля. Характеристики указываются отдельно для каждого студенческого билета.'),
            ('Номер студенческого билета', 'Для дополнительных билетов обязателен. Указывайте как текст, чтобы сохранить начальные нули.'),
            ('Факультет, программа, курс, уровень, форма, группа', 'Необязательные характеристики выбранного студенческого билета.'),
            ('Формат дат', 'ДД.ММ.ГГГГ, например 01.09.2026.'),
            ('Дата окончания обучения', 'Для бюджетников ' + ('обязательна по правилам организации.' if required_budget_end else 'необязательна при текущих настройках организации.')),
        ]
    elif template_kind == 'students_update':
        guidance = [
            ('Назначение строки', 'Каждая строка обновляет существующий студенческий билет. Новые записи не создаются.'),
            ('Ключ записи', 'Логин и номер студенческого билета обязательны. Оба значения должны точно соответствовать записи в реестре.'),
            ('Поля обновления', 'Укажите все значения, которые должны остаться у пользователя после обновления. Пустые необязательные ячейки очищают соответствующее поле.'),
            ('Общие данные', 'ФИО, пол и гражданство одного логина должны совпадать во всех строках с разными студенческими билетами.'),
            ('Формат дат', 'ДД.ММ.ГГГГ, например 01.09.2026.'),
            ('Пароль и статус учётной записи', 'Не меняются этим шаблоном.'),
            ('Дата окончания обучения', 'Для бюджетников ' + ('обязательна по правилам организации.' if required_budget_end else 'необязательна при текущих настройках организации.')),
        ]
    elif template_kind == 'settlement_assignments':
        guidance = [
            ('Назначение строки', 'Обновляет доступные общежития и период поселения у существующего студенческого билета. Новые пользователи не создаются.'),
            ('Ключ записи', 'Логин и номер студенческого билета обязательны.'),
            ('Доступные общежития', 'Выберите одну из комбинаций: ВО + Общ. №6 + Петергоф; Петергоф; Общ. №11 + Петергоф. Значение × означает полный запрет поселения. Пустая ячейка означает, что данные ещё не обработаны.'),
            ('Нарушение №1', '0 или 1. 1 — наличие дебиторской задолженности.'),
            ('Нарушение №2', '0 или 1. 1 — нарушение правил проживания в общежитии.'),
            ('Причина', 'При × обязательны оба флага. Если хотя бы один равен 1, причина определяется автоматически; при 0/0 укажите конкретную причину (Прочее). Повторите одинаковые значения во всех строках одного логина.'),
            ('Дата начала поселения', 'Допустимые начала: 15.09.ГГГГ, 15.10.ГГГГ, 29.08.ГГГГ или 15.09.ГГГГ.'),
            ('Дата окончания поселения', 'Допустимые окончания: 30.06.ГГГГ+1 или 31.07.ГГГГ+1 в соответствии с датой начала. Значение ○ означает «до окончания срока обучения». Пустая ячейка — не обработано.'),
            ('Формат дат', 'ДД.ММ.ГГГГ, например 15.09.2026.'),
        ]
    else:
        guidance = [
            ('Добавление строки', f'Каждое новое койко-место заполняйте в следующей пустой строке. Шаблон рассчитан на {MAX_IMPORT_ROWS} строк.'),
            (f'{building_title} и этаж', 'Обязательные поля. Выберите здание из списка; этаж должен существовать в системе.'),
            ('Блок', 'Необязательное поле. Новый блок будет создан автоматически. В коридорных общежитиях оставьте пустым.'),
            ('Номер комнаты и вместимость', 'Обязательные поля. Новая комната будет создана автоматически.'),
            ('Категория комфортности', 'Для новой комнаты обязательна. Для существующей комнаты поле можно оставить пустым.'),
            ('Номер койко-места', 'Обязательное поле. Номер должен быть уникален в пределах комнаты.'),
            ('Пол', 'Необязательное поле. По умолчанию ограничений нет.'),
            ('Тарифы', 'В каждой колонке тарифа поставьте 1 для назначения или 0 для отказа. Колонки тарифов других зданий автоматически подсвечиваются серым; для них допустимы только 0 или пустое значение.'),
            ('Статус койко-места', 'Для существующего места укажите целевой статус. Пустое значение не меняет статус. Новое место создаётся как черновик.'),
        ]
    for title, description in guidance:
        instruction.append([title, description])
    for cell in instruction[1]:
        cell.fill = header_fill
        cell.font = header_font
    instruction.freeze_panes = 'A2'
    instruction.sheet_view.showGridLines = False
    for row in instruction.iter_rows(min_row=2):
        row[0].font = Font(bold=True, color='263655')
        row[1].alignment = Alignment(wrap_text=True, vertical='top')
        instruction.row_dimensions[row[0].row].height = 30

    entries = {item['code']: item['values'] for item in reference_options(db)}
    labels = lambda code, omit_any=False: [item['label'] for item in entries[code]
                                           if not omit_any or item['code'] != 'ANY']
    visible = book.create_sheet('Справочники')
    hidden = book.create_sheet('Справочные значения')
    hidden.sheet_state = 'hidden'
    if template_kind in ('students', 'students_update'):
        options = {
            'Пол': labels('gender'), 'Гражданство': labels('citizenship_category', omit_any=True),
            'Основа обучения': labels('education_basis'), 'Статус обучения': labels('study_status'),
            'Льгота': list(STUDENT_BENEFITS),
            'Уровень образования': ['Бакалавриат', 'Специалитет', 'Магистратура', 'Аспирантура', 'Ординатура', 'Ассистентура-стажировка', 'Среднее профессиональное'],
            'Форма обучения': ['Очная', 'Очно-заочная', 'Заочная'],
        }
    elif template_kind == 'settlement_assignments':
        options = {'Доступные общежития': ['ВО + Общ. №6 + Петергоф', 'Петергоф', 'Общ. №11 + Петергоф', '×'], 'Нарушение №1':['0','1'], 'Нарушение №2':['0','1']}
    else:
        options = {
            'Пол': labels('gender_policy'),
            'Категория комфортности': [item['name'] for item in categories],
            building_title: [item['name'] for item in buildings],
            'Этаж': [str(item['floor_number']) for item in floors],
            'Блок': [item['name'] for item in blocks],
            'Номера тарифов': [item['tariff_number'] for item in tariffs],
            'Статус койко-места': ['Черновик', 'Активно', 'Неактивно'],
        }

    for idx, (title, choices) in enumerate(options.items(), 1):
        column = get_column_letter(idx)
        hidden.cell(1, idx, title)
        visible.cell(1, idx, title)
        visible.column_dimensions[column].width = max(23, len(title) + 10)
        unique_choices = list(dict.fromkeys(str(value) for value in choices if value is not None))
        for number, value in enumerate(unique_choices, 2):
            hidden.cell(number, idx, value)
            visible.cell(number, idx, value)
        if not unique_choices or title not in header_map:
            continue
        col = get_column_letter(header_map[title])
        validation = DataValidation(type='list',
            formula1='INDIRECT("\'Справочные значения\'!$%s$2:$%s$%s")' % (column, column, len(unique_choices) + 1),
            allow_blank=True)
        validation.showErrorMessage = title != 'Блок'
        validation.errorTitle = 'Значение отсутствует в справочнике'
        validation.error = 'Выберите значение из списка.'
        sheet.add_data_validation(validation)
        validation.add(f'{col}{data_start}:{col}{last_row}')

    for cell in visible[1]:
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(wrap_text=True, vertical='center', horizontal='center')
    visible.freeze_panes = 'A2'
    visible.sheet_view.showGridLines = False

    if template_kind in ('students', 'students_update'):
        for title in ('Дата начала обучения', 'Дата окончания обучения'):
            col = get_column_letter(header_map[title])
            validation = DataValidation(type='date', operator='between',
                formula1='DATE(1900,1,1)', formula2='DATE(2100,12,31)', allow_blank=True)
            validation.showErrorMessage = False
            sheet.add_data_validation(validation)
            validation.add(f'{col}{data_start}:{col}{last_row}')
        course_col = get_column_letter(header_map['Курс'])
        course_validation = DataValidation(type='whole', operator='between', formula1='1', formula2='20', allow_blank=True)
        course_validation.showErrorMessage = True
        course_validation.error = 'Укажите целое число от 1 до 20.'
        sheet.add_data_validation(course_validation)
        course_validation.add(f'{course_col}{data_start}:{course_col}{last_row}')
        if required_budget_end:
            budget_label = next(value['label'] for value in entries['education_basis'] if value['code'] == 'BUDGET')
            fill = PatternFill('solid', fgColor='FFF0D5')
            basis_col = get_column_letter(header_map['Основа обучения'])
            end_col = get_column_letter(header_map['Дата окончания обучения'])
            sheet.conditional_formatting.add(f'{end_col}{data_start}:{end_col}{last_row}',
                FormulaRule(formula=[f'AND(${basis_col}{data_start}="{budget_label}",${end_col}{data_start}="")'], fill=fill))
    elif template_kind == 'settlement_assignments':
        start_col = get_column_letter(header_map['Дата начала поселения'])
        start_validation = DataValidation(type='date', operator='between', formula1='DATE(1900,1,1)', formula2='DATE(2100,12,31)', allow_blank=True)
        start_validation.showErrorMessage = False
        sheet.add_data_validation(start_validation)
        start_validation.add(f'{start_col}{data_start}:{start_col}{last_row}')
    else:
        if tariffs:
            for item in tariff_columns:
                col = get_column_letter(item['column'])
                validation = DataValidation(type='list', formula1='"0,1"', allow_blank=True)
                validation.showErrorMessage = True
                validation.errorTitle = 'Неверное значение тарифа'
                validation.error = 'Укажите 1 для назначения тарифа или 0 для отказа.'
                sheet.add_data_validation(validation)
                validation.add(f'{col}{data_start}:{col}{last_row}')
                # A differential fill must carry the same color in both OOXML
                # color slots: spreadsheet readers differ in how they paint a dxf.
                # Keep applicable tariff cells unfilled; only mismatches are gray.
                gray = PatternFill(patternType='solid', fgColor='FFD1D5DB', bgColor='FFD1D5DB')
                building = next(b for b in buildings if int(b['id']) == item['building_id'])
                aliases = list(dict.fromkeys(str(alias).strip() for alias in
                    (building.get('name'), building.get('code'), building['id'])
                    if alias is not None and str(alias).strip()))
                selected = f'TRIM($A{data_start}&"")'
                comparisons = ','.join(f'{selected}<>"{alias.replace(chr(34), chr(34)*2)}"'
                    for alias in aliases)
                formula = f'AND({selected}<>"",{comparisons})'
                sheet.conditional_formatting.add(f'{col}{data_start}:{col}{last_row}',
                    FormulaRule(formula=[formula], fill=gray, stopIfTrue=True))
        else:
            tariff_col = get_column_letter(header_map['Номера тарифов'])
            tariff_choices = [str(item['tariff_number']) for item in rows(db,
                """SELECT tariff_number FROM dorm_booking.tariffs WHERE organization_id=:org AND status='ACTIVE' AND tariff_number IS NOT NULL ORDER BY tariff_number""", org=org_id)]
            if tariff_choices:
                col = get_column_letter(1)
                validation = DataValidation(type='list', formula1='"' + ','.join(tariff_choices) + '"', allow_blank=True)
                validation.showErrorMessage = False
                sheet.add_data_validation(validation)
                validation.add(f'{tariff_col}{data_start}:{tariff_col}{last_row}')
        # Keep one empty spacer column between the two reference tables.
        visible.column_dimensions['H'].width = 4
        tariff_headers = ['Номер тарифа', building_title, 'Тип здания', 'Категория комфортности',
            'Вместимость', 'Категория проживающего', 'Гражданство', 'Сезон', 'Стоимость, руб.',
            'Единица оплаты', 'Статус']
        tariff_widths = [16, 32, 20, 28, 15, 27, 21, 25, 18, 18, 16]
        for index, (title, width) in enumerate(zip(tariff_headers, tariff_widths), 9):
            cell = visible.cell(1, index, title)
            cell.font = header_font
            cell.fill = header_fill
            cell.alignment = Alignment(wrap_text=True, vertical='center', horizontal='center')
            visible.column_dimensions[get_column_letter(index)].width = width
        visible.row_dimensions[1].height = 34
        label_maps = {key: {v['code']:v['label'] for v in values} for key,values in entries.items()}
        def tariff_reference_label(key, value):
            return label_maps.get(key, {}).get(value, value or '')
        for row_number, tariff in enumerate(tariffs, 2):
            values = (tariff['tariff_number'], tariff['building_name'],
                tariff_reference_label('building_type', tariff.get('building_type')),
                tariff['category_name'], tariff['room_capacity'],
                tariff_reference_label('occupant_category', tariff.get('occupant_category')),
                tariff_reference_label('citizenship_category', tariff.get('citizenship_category')),
                tariff.get('season_name') or 'Круглогодичный', tariff.get('amount'),
                tariff_reference_label('billing_unit', tariff.get('billing_unit')), 'Активен')
            for index, value in enumerate(values, 9):
                cell = visible.cell(row_number, index, value)
                cell.alignment = Alignment(vertical='center', wrap_text=True)
                if row_number % 2 == 0:
                    cell.fill = PatternFill('solid', fgColor='F0F3F8')
            visible.cell(row_number, 17).number_format = '#,##0.00'
            visible.row_dimensions[row_number].height = 29

    stream = io.BytesIO()
    book.save(stream)
    return Response(content=stream.getvalue(),
        media_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        headers={'Content-Disposition': _excel_attachment(
            {'students': 'Шаблон_импорта_студентов.xlsx', 'students_update': 'Шаблон_обновления_пользователей.xlsx', 'settlement_assignments': 'Шаблон_доступных_общежитий_и_периодов.xlsx', 'beds': 'Шаблон_импорта_койко-мест.xlsx'}[template_kind],
            f'{template_kind}_import.xlsx'), 'Cache-Control': 'private, no-store'})


@app.get('/api/platform/amenities')
def platform_amenities(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'PLATFORM_ADMIN')
    return rows(db,"""SELECT a.id,a.code,a.name,a.amenity_group,a.is_active,
        a.organization_id, o.short_name AS owner_organization_short_name,
        COALESCE(req.organization_short_name_snapshot, o.short_name, 'Платформа') AS author_organization_short_name,
        CASE WHEN a.organization_id IS NULL THEN 'GLOBAL' ELSE 'LOCAL' END AS amenity_scope,
        COALESCE((SELECT jsonb_agg(jsonb_build_object(
                'id', used.organization_id, 'short_name', used.short_name)
                ORDER BY used.short_name, used.organization_id)
            FROM (SELECT DISTINCT av.organization_id,o.short_name
                FROM dorm_booking.amenity_values av
                JOIN dorm_booking.organizations o ON o.id=av.organization_id
                WHERE av.amenity_id=a.id AND av.is_present=true) used),
            '[]'::jsonb) AS used_by_organizations
        FROM dorm_booking.amenity_definitions a
        LEFT JOIN dorm_booking.organizations o ON o.id=a.organization_id
        LEFT JOIN LATERAL (
            SELECT cr.organization_short_name_snapshot
            FROM dorm_booking.amenity_change_requests cr
            WHERE cr.created_amenity_id=a.id AND cr.status='APPROVED'
            ORDER BY cr.reviewed_at ASC NULLS LAST,cr.id ASC LIMIT 1
        ) req ON TRUE
        ORDER BY a.is_active DESC,a.organization_id NULLS FIRST,a.amenity_group,a.name""")


@app.post('/api/platform/amenities')
def platform_create_amenity(body: AmenityIn,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'PLATFORM_ADMIN')
    if body.amenity_group not in ('FURNITURE','PERSONAL_KIT','HALLWAY','KITCHEN','BATHROOM','INFRASTRUCTURE','OTHER'):
        fail('Неизвестная группа оснащения')
    code='SYS_NEW_'+secrets.token_hex(12).upper()
    if not body.name.strip():
        fail('Укажите название')
    try:
        aid=scalar(db,"""INSERT INTO dorm_booking.amenity_definitions
              (organization_id,code,name,amenity_group)
              VALUES(NULL,:code,:name,:grp) RETURNING id""",
              code=code,name=body.name.strip(),grp=body.amenity_group)
        generated_code=f'SYS_AMENITY_{aid}'
        if scalar(db, '''SELECT 1 FROM dorm_booking.amenity_definitions
                        WHERE organization_id IS NULL AND lower(code)=lower(:code)''',
                  code=generated_code):
            generated_code='SYS_AMENITY_'+secrets.token_hex(12).upper()
        db.execute(text('UPDATE dorm_booking.amenity_definitions SET code=:code WHERE id=:id'),
                   {'code':generated_code, 'id':aid})
        log(db,u,'GLOBAL_AMENITY_CREATED','amenity_definitions',aid,body.name)
        db.commit()
        return {'id':aid}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


@app.put('/api/platform/amenities/{amenity_id}/status')
def platform_amenity_status(amenity_id:int,body:dict,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'PLATFORM_ADMIN')
    active=body.get('is_active')
    if not isinstance(active,bool):
        fail('Укажите is_active: true или false')
    existing=row(db,"""SELECT id FROM dorm_booking.amenity_definitions
        WHERE id=:id AND organization_id IS NULL""",id=amenity_id)
    if not existing:
        fail('Общая характеристика не найдена',404)
    try:
        db.execute(text('UPDATE dorm_booking.amenity_definitions SET is_active=:a WHERE id=:id'),
            {'a':active,'id':amenity_id})
        log(db,u,'GLOBAL_AMENITY_STATUS_CHANGED','amenity_definitions',amenity_id)
        db.commit()
        return {'ok':True}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


class AdminIn(BaseModel):
    organization_id:int = Field(gt=0)
    login:str = Field(min_length=2, max_length=160)
    full_name:str = Field(min_length=3, max_length=300)
    password:str=Field(min_length=12, max_length=128)


@app.post('/api/platform/admins')
def platform_admin_create(body:AdminIn,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'PLATFORM_ADMIN')
    if body.login.strip().casefold()==body.password.casefold():
        fail('Пароль не должен совпадать с логином')
    if not row(db,'SELECT id FROM dorm_booking.organizations WHERE id=:o',o=body.organization_id):
        fail('Организация не найдена')
    try:
        uid=scalar(db,"""INSERT INTO dorm_booking.users(organization_id,login,last_name,first_name,middle_name,password_hash,role,status)
                VALUES(:o,:login,:last,:first,:middle,:hash,'ORG_ADMIN','ACTIVE') RETURNING id""",
              o=body.organization_id,login=body.login,last=split_full_name(body.full_name)[0],first=split_full_name(body.full_name)[1],middle=split_full_name(body.full_name)[2],hash=make_hash(body.password))
        log(db,u,'ORG_ADMIN_CREATED','users',uid,body.full_name,org_id=body.organization_id)
        db.commit()
        return {'id':uid}
    except SQLAlchemyError as e:
        db.rollback()
        raise wrap_db_error(e)


@app.get('/api/platform/logs')
def platform_logs(query:Optional[str]=None, result:Optional[str]=None,
                  event_type:Optional[str]=None,organization_id:Optional[int]=None,
                  date_from:Optional[date]=None,date_to:Optional[date]=None,
                  limit:int=100,offset:int=0,
                  db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'PLATFORM_ADMIN')
    if not 1<=limit<=500 or offset<0:
        fail('Допустимая страница журнала: limit 1–500, offset от 0',422)
    if result and result not in ('SUCCESS','ERROR','INFO'):
        fail('Недопустимый результат операции',422)
    if date_from and date_to and date_from>date_to:
        fail('Начальная дата не может быть позже конечной',422)
    filters=[]
    params={'limit':limit,'offset':offset}
    if query and query.strip():
        filters.append('''(l.message ILIKE :search OR l.event_type ILIKE :search OR
            l.entity_type ILIKE :search OR u.login ILIKE :search OR
            u.archived_login ILIKE :search OR
            l.details->>'attempted_login' ILIKE :search OR
            l.details->>'actor_login' ILIKE :search OR
            l.details->>'request_id' = :exact_search OR
            l.details->>'trace_id' = :exact_search OR
            l.details->>'order_id' = :exact_search OR
            l.details->>'bank_fingerprint' = :exact_search OR
            coalesce(o.short_name,'') ILIKE :search OR
            CAST(l.id AS text) = :exact_search)''')
        params.update(search='%'+query.strip()[:120]+'%',exact_search=query.strip()[:120])
    if result:
        filters.append('l.result=:result');params['result']=result
    if event_type:
        filters.append('l.event_type=:event');params['event']=event_type
    if organization_id is not None:
        filters.append('l.organization_id=:org');params['org']=organization_id
    if date_from:
        filters.append("l.created_at >= (CAST(CAST(:date_from AS date) AS timestamp) AT TIME ZONE 'Europe/Moscow')");params['date_from']=date_from
    if date_to:
        filters.append("l.created_at < ((CAST(:date_to AS date) + INTERVAL '1 day') AT TIME ZONE 'Europe/Moscow')");params['date_to']=date_to
    join='''FROM dorm_booking.activity_logs l
       LEFT JOIN dorm_booking.users u ON u.id=l.actor_user_id
       LEFT JOIN dorm_booking.organizations o ON o.id=l.organization_id'''
    where=(' WHERE '+' AND '.join(filters)) if filters else ''
    total=scalar(db,'SELECT count(*) '+join+where,**params)
    data=rows(db,'''SELECT l.*,COALESCE(l.details->>'actor_login',u.archived_login,u.login) AS actor_login,
       concat_ws(' ',u.last_name,u.first_name,u.middle_name) AS actor_name,
       o.short_name AS organization_short_name '''+join+where+
       ' ORDER BY l.created_at DESC,l.id DESC LIMIT :limit OFFSET :offset',**params)
    event_types=[r['event_type'] for r in rows(db,
        'SELECT DISTINCT event_type FROM dorm_booking.activity_logs ORDER BY event_type')]
    return {'items':data,'total':total or 0,'offset':offset,'limit':limit,'event_types':event_types}


@app.get('/api/platform/gpb/diagnostics')
def platform_gpb_diagnostics(hours:int=24, query:Optional[str]=None,
                  stage:Optional[str]=None, limit:int=100, offset:int=0,
                  db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'PLATFORM_ADMIN')
    if hours not in (1,6,24,72,168) or not 1<=limit<=200 or offset<0:
        fail('Недопустимый диапазон журнала',422)
    if stage not in (None,'ALL','CPA','RP','START','STATE','RETRY','ERROR'):
        fail('Недопустимый этап журнала',422)
    params={'hours':hours,'limit':limit,'offset':offset}
    filters=["l.created_at>=clock_timestamp()-CAST(:hours AS integer)*interval '1 hour'","left(l.event_type,4)='GPB_'"]
    if query and query.strip():
        q=query.strip()[:120]
        # Bound search values only; no raw bank tokens are needed.
        params.update(q=q,search='%'+q+'%')
        filters.append("""(l.details->>'order_id'=:q OR l.details->>'trace_id'=:q
            OR l.details->>'bank_fingerprint'=:q OR l.details->>'student_login' ILIKE :search
            OR l.message ILIKE :search)""")
    if stage in ('CPA','RP'):
        params['stage']=stage
        filters.append("(l.details->>'callback'=:stage OR l.event_type='GPB_'||:stage)")
    elif stage in ('START','STATE','RETRY'):
        params['event']='GPB_'+stage;filters.append('l.event_type=:event')
    elif stage=='ERROR':
        filters.append("l.result='ERROR'")
    where=' AND '.join(filters)
    data=rows(db,"""SELECT l.id,l.created_at,l.event_type,l.result,l.message,l.details
        FROM dorm_booking.activity_logs l WHERE """+where+
        " ORDER BY l.created_at DESC,l.id DESC LIMIT :limit OFFSET :offset",**params)
    total=scalar(db,'SELECT count(*) FROM dorm_booking.activity_logs l WHERE '+where,**params)
    # A short checkout list is independent of the audit write: successfully
    # created orders can be located even if a callback never reached FastAPI.
    order_params={'hours':hours}
    order_filter=''
    if query and ORDER_RE.fullmatch(query.strip()):
        order_filter=' AND id=:order_id';order_params['order_id']=query.strip()
    elif query and query.strip():
        order_filter=' AND (identity_key ILIKE :search OR id=:exact)'
        order_params.update(search='%'+query.strip()[:120]+'%',exact=query.strip()[:120])
    orders=rows(db,"""SELECT id,state,draft_kind,amount_minor,created_at,updated_at,
         bank_token IS NOT NULL AS bank_token_bound,rp_first_received_at,rp_acknowledged_at,
         booking_id,bundle_id,attempts,last_error
        FROM dorm_booking.gpb_payment_orders
        WHERE created_at>=clock_timestamp()-CAST(:hours AS integer)*interval '1 hour'"""+order_filter+
        " ORDER BY created_at DESC,id DESC LIMIT 50",**order_params)
    return {'items':data,'total':total or 0,'offset':offset,'limit':limit,'orders':orders,
            'writer':gpb_callback_diagnostics.status(),'server_time':datetime.now(timezone.utc).isoformat()}


class GuestRequest(BaseModel):
    organization_id:int = Field(gt=0)
    last_name:str=Field(min_length=1,max_length=150)
    first_name:str=Field(min_length=1,max_length=150)
    middle_name:Optional[str]=None
    password:str=Field(min_length=12, max_length=128)
    email:str=Field(min_length=3,max_length=320)
    gender:str
    citizenship_category:str
    request_source:str='ADMIN'
    inviter_login:Optional[str]=Field(default=None,max_length=160)
    check_in:date
    check_out:date


@app.post('/api/guest/request')
def guest_request(body:GuestRequest,request:Request,db:Session=Depends(db_session)):
    enforce_public_rate_limit(db,request,'guest_request',20,3600)
    # Guest sign-up is request-only. Account cannot log in until final admin approval.
    if body.request_source not in ('STUDENT','ADMIN') or body.check_out<=body.check_in or (body.check_out-body.check_in).days>7:
        fail('Гость может запросить размещение на срок до 7 дней')
    if body.gender not in ('MALE','FEMALE') or body.citizenship_category not in ('RUSSIAN','FOREIGN'):
        fail('Пол и гражданство обязательны')
    email = body.email.strip().lower()
    if not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', email):
        fail('Некорректный email гостя')
    guest_login = email.split('@', 1)[0]
    if not guest_login or len(guest_login) > 160:
        fail('Некорректный логин, полученный из email')
    if not body.last_name.strip() or not body.first_name.strip():
        fail('Укажите фамилию и имя гостя')
    if row(db, """SELECT id FROM dorm_booking.users
              WHERE organization_id=:o AND lower(login)=lower(:login)""",
           o=body.organization_id,login=guest_login):
        fail('Логин из указанного email уже занят в организации. Укажите другой email.',409)

    org=row(db,'SELECT id FROM dorm_booking.organizations WHERE id=:id AND status=\'ACTIVE\'',id=body.organization_id)
    if not org:
        fail('Организация не найдена',404)
    if body.request_source == 'STUDENT':
        if not (body.inviter_login or '').strip():
            fail('Для приглашения студентом укажите его логин', 422)
        invite=row(db,"""SELECT id,role,organization_id FROM dorm_booking.users
              WHERE lower(login)=lower(:login) AND role='STUDENT' AND status='ACTIVE'
                AND organization_id=:org LIMIT 1""",
              login=body.inviter_login.strip(),org=body.organization_id)
        if not invite:
            fail('Приглашающий студент не найден в выбранной организации',404)
    else:
        # Schema requires an org-admin inviter ID. When a guest chooses the
        # administration rather than a specific person, use a valid admin for
        # routing; the final approver is captured separately in admin_approved_by.
        invite=row(db,"""SELECT id,role,organization_id FROM dorm_booking.users
            WHERE organization_id=:org AND role='ORG_ADMIN' AND status='ACTIVE'
            ORDER BY id LIMIT 1""", org=body.organization_id)
        if not invite:
            fail('В организации пока нет действующего администратора',409)
    try:
        uid=scalar(db,"""INSERT INTO dorm_booking.users(organization_id,login,last_name,first_name,middle_name,email,
          gender,citizenship_category,password_hash,role,status)
          VALUES(:o,:login,:last,:first,:middle,:email,:gender,:cit,:hash,'GUEST','PENDING') RETURNING id""",
          o=body.organization_id,login=guest_login,last=body.last_name.strip(),first=body.first_name.strip(),middle=(body.middle_name or '').strip() or None,email=email,
          gender=body.gender,cit=body.citizenship_category,hash=make_hash(body.password))
        gid=scalar(db,"""INSERT INTO dorm_booking.guest_accesses(host_organization_id,request_source,
             sponsor_user_id,inviter_admin_user_id,guest_user_id,status,starts_at,expires_at)
          VALUES(:org,:source,:sponsor,:admin,:guest,:status,:start,:finish) RETURNING id""",
          org=body.organization_id,source=body.request_source,
          sponsor=invite['id'] if body.request_source=='STUDENT' else None,
          admin=invite['id'] if body.request_source=='ADMIN' else None,guest=uid,
          status='WAITING_STUDENT' if body.request_source=='STUDENT' else 'WAITING_ADMIN',
          start=datetime.combine(body.check_in,datetime.min.time(),ZoneInfo(require_env('DEFAULT_TIMEZONE'))),
          finish=datetime.combine(body.check_out,datetime.min.time(),ZoneInfo(require_env('DEFAULT_TIMEZONE'))))
        # Notify all active organization administrators; a student invitation still
        # needs sponsor approval before the admin may finalize it.
        db.execute(text("""INSERT INTO dorm_booking.notifications
            (recipient_user_id,organization_id,notification_type,title,body,guest_access_id)
            SELECT adm.id,:org,'GUEST_REQUEST','Новый гостевой запрос',:notice,:guest
            FROM dorm_booking.users adm WHERE adm.organization_id=:org
              AND adm.role='ORG_ADMIN' AND adm.status='ACTIVE'"""),
            {'org':body.organization_id, 'guest':gid,
             'notice': 'Ожидает согласования студента' if body.request_source=='STUDENT'
                 else 'Ожидает согласования администратора'})
        log(db,None,'GUEST_REQUEST','guest_accesses',gid, 'Запрос гостевого размещения',org_id=body.organization_id)
        db.commit()
        return {'id':gid,'status':'WAITING_STUDENT' if body.request_source=='STUDENT' else 'WAITING_ADMIN'}
    except SQLAlchemyError as e:
        db.rollback()
        raise wrap_db_error(e)


GUEST_APPROVALS_QUERY = """SELECT g.id,g.host_organization_id,g.request_source,g.sponsor_user_id,
    g.inviter_admin_user_id,g.guest_user_id,g.status,g.starts_at,g.expires_at,
    g.sponsor_confirmed_at,g.admin_approved_by,g.admin_approved_at,
    g.decision_reason,g.decision_at,g.decision_by,g.created_at,
    concat_ws(' ',ug.last_name,ug.first_name,ug.middle_name) AS guest_name,
    ug.login AS guest_login, ug.gender,ug.citizenship_category,
    org.short_name AS organization_name,
    concat_ws(' ',decision_user.last_name,decision_user.first_name,decision_user.middle_name) AS decision_by_name,
    COALESCE((SELECT json_agg(json_build_object(
           'action',hist.action,'reason',hist.reason,'date',hist.created_at,
           'actor_name',concat_ws(' ',actor.last_name,actor.first_name,actor.middle_name),
           'actor_login',actor.login)
           ORDER BY hist.created_at,hist.id)
        FROM dorm_booking.guest_access_decisions hist
        LEFT JOIN dorm_booking.users actor ON actor.id=hist.actor_user_id
        WHERE hist.guest_access_id=g.id),'[]'::json) AS history
    FROM dorm_booking.guest_accesses g
    JOIN dorm_booking.users ug ON ug.id=g.guest_user_id
    JOIN dorm_booking.organizations org ON org.id=g.host_organization_id
    LEFT JOIN dorm_booking.users decision_user ON decision_user.id=g.decision_by
"""

@app.get('/api/guest/approvals')
def guest_approvals(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    if u['role']=='STUDENT':
        return rows(db,GUEST_APPROVALS_QUERY+" WHERE g.sponsor_user_id=:id ORDER BY g.created_at DESC",id=u['id'])
    if u['role']=='ORG_ADMIN':
        return rows(db,GUEST_APPROVALS_QUERY+" WHERE g.host_organization_id=:org ORDER BY g.created_at DESC",org=u['organization_id'])
    fail('Недостаточно прав',403)


class GuestDecision(BaseModel):
    reason: str = Field(default='',max_length=1000)


@app.post('/api/guest/approvals/{gid}/approve')
def approve_guest(gid:int, body:GuestDecision,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    guest=row(db,'SELECT * FROM dorm_booking.guest_accesses WHERE id=:id FOR UPDATE',id=gid)
    if not guest:
        fail('Заявка гостя не найдена',404)
    if u['role']=='STUDENT' and guest['sponsor_user_id']==u['id'] and guest['status']=='WAITING_STUDENT':
        db.execute(text("""UPDATE dorm_booking.guest_accesses
          SET status='WAITING_ADMIN',sponsor_confirmed_at=now(),
              decision_reason=:reason,decision_by=:actor,decision_at=now() WHERE id=:id"""),
              dict(id=gid,reason=body.reason.strip() or None,actor=u['id']))
        db.execute(text("""INSERT INTO dorm_booking.notifications
            (recipient_user_id,organization_id,notification_type,title,body,guest_access_id)
            SELECT adm.id,:org,'GUEST_STUDENT_APPROVED',
                   'Гость согласован студентом','Требуется решение администратора',:guest
            FROM dorm_booking.users adm WHERE adm.organization_id=:org
              AND adm.role='ORG_ADMIN' AND adm.status='ACTIVE'"""),
            {'org':guest['host_organization_id'], 'guest':gid})
    elif u['role']=='ORG_ADMIN' and guest['host_organization_id']==u['organization_id'] and guest['status']=='WAITING_ADMIN':
        db.execute(text("""UPDATE dorm_booking.guest_accesses
           SET status='ACTIVE',admin_approved_by=:actor, admin_approved_at=now(),
               decision_reason=:reason,decision_by=:actor,decision_at=now() WHERE id=:id"""),
           dict(id=gid,actor=u['id'],reason=body.reason.strip() or None))
        db.execute(text("UPDATE dorm_booking.users SET status='ACTIVE' WHERE id=:uid"),dict(uid=guest['guest_user_id']))
    else:
        fail('Заявка недоступна для согласования',403)
    db.execute(text("""INSERT INTO dorm_booking.guest_access_decisions
        (guest_access_id,actor_user_id,action,reason)
        VALUES (:gid,:actor,:action,:reason)"""),
        {'gid':gid,'actor':u['id'],'action':'STUDENT_APPROVED' if u['role']=='STUDENT' else 'ADMIN_APPROVED',
         'reason':body.reason.strip() or None})
    log(db,u,'GUEST_APPROVED','guest_accesses',gid,details={'note':body.reason.strip()})
    db.commit()
    return {'ok':True}


@app.post('/api/guest/approvals/{gid}/reject')
def reject_guest(gid:int,body:GuestDecision,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    reason=body.reason.strip()
    if not reason:
        fail('Укажите причину отклонения приглашения',422)
    guest=row(db,'SELECT * FROM dorm_booking.guest_accesses WHERE id=:id FOR UPDATE',id=gid)
    if not guest:
        fail('Приглашение не найдено',404)
    student_can=u['role']=='STUDENT' and guest['sponsor_user_id']==u['id'] and guest['status']=='WAITING_STUDENT'
    admin_can=u['role']=='ORG_ADMIN' and guest['host_organization_id']==u['organization_id'] and guest['status']=='WAITING_ADMIN'
    if not (student_can or admin_can):
        fail('Приглашение недоступно для отклонения',403)
    db.execute(text("""UPDATE dorm_booking.guest_accesses SET status='REJECTED',
        decision_reason=:reason,decision_by=:actor,decision_at=now() WHERE id=:id"""),
        {'reason':reason,'actor':u['id'],'id':gid})
    db.execute(text("""INSERT INTO dorm_booking.guest_access_decisions
        (guest_access_id,actor_user_id,action,reason)
        VALUES (:gid,:actor,:action,:reason)"""),
        {'gid':gid,'actor':u['id'],'action':'STUDENT_REJECTED' if student_can else 'ADMIN_REJECTED','reason':reason})
    log(db,u,'GUEST_REJECTED','guest_accesses',gid,details={'reason':reason})
    db.commit()
    return {'ok':True}


@app.get('/api/config')
def public_config():
    # EvaMaps search runs in the browser using a domain-bound public project key.
    return {'maps_provider': 'EvaMaps', 'geocoding_provider': 'EvaMaps',
            'evamaps_public_key': os.environ.get('EVAMAPS_PUBLIC_KEY', '').strip(),
            'payment_provider':'gpb_test' if GPB.enabled else 'legacy'}


class QuoteInput(BaseModel):
    student_card_id: Optional[int] = Field(default=None, gt=0)
    mode: str
    offer_id: int
    check_in: date
    check_out: Optional[date] = None  # Only the guest specifies checkout


def booking_offset_quote(db, user, amount):
    if user.get('role')!='STUDENT': return {}
    policy=row(db,"""SELECT br.booking_offset_percent FROM dorm_booking.booking_rules br
        JOIN dorm_booking.organizations o ON o.id=br.organization_id
        WHERE br.organization_id=:org AND o.organization_type='UNIVERSITY' AND br.booking_offset_enabled""",org=user['organization_id'])
    if not policy: return {}
    percent=Decimal(str(policy['booking_offset_percent']))
    credit=(Decimal(str(amount))*percent/Decimal(100)).quantize(Decimal('0.01'),rounding=ROUND_HALF_UP)
    return {'booking_offset_percent':percent,'booking_offset_amount':credit}


@app.post('/api/quote')
def quote(body: QuoteInput, db: Session=Depends(db_session), u:dict=Depends(current_user)):
    roles(u,'STUDENT','GUEST')
    verify_catalog_student_card(u, getattr(body, 'student_card_id', None))
    require_student_booking_permission(db, u)
    offer_building_id = require_guest_offer(db,u,body.mode,body.offer_id)
    host_org_id = partner_host_id(db, u, offer_building_id)
    validate_arrival_day(db,arrival_organization(db,offer_building_id),body.check_in)
    selected_tariff_id = None
    booking_user = u
    if u['role'] == 'STUDENT':
        booking_user, finish, _selection, selected_tariff_id, offer = student_offer_booking_context(
            db, u, body.mode, body.offer_id, offer_building_id, body.check_in, host_org_id=host_org_id)
        category = booking_user.get('education_basis')
        citizenship = booking_user.get('citizenship_category')
    else:
        finish, _ = booking_period_for_person(db, u, body.check_in, body.check_out,
                                               host_org_id=host_org_id)
        category = 'GUEST'
        citizenship = u.get('citizenship_category')
        if body.mode=='EXACT_BED':
            offer=row(db,"""SELECT b.organization_id,r.building_id,r.comfort_category_id,r.capacity,
                      b.tariff_id
              FROM dorm_booking.beds b JOIN dorm_booking.rooms r ON r.id=b.room_id
              WHERE b.id=:id AND b.status='ACTIVE'""",id=body.offer_id)
        elif body.mode=='QUOTA':
            offer=row(db,"""SELECT organization_id,building_id,comfort_category_id,room_capacity AS capacity
              FROM dorm_booking.quota_pools WHERE id=:id AND status='ACTIVE'""",id=body.offer_id)
        else:
            fail('Неизвестный режим бронирования')
        if not offer:
            fail('Предложение не найдено',404)
    if not category or not citizenship:
        fail('У пользователя не указана категория проживания или гражданство')
    if offer['organization_id']!=u['organization_id']:
        rule=row(db,"SELECT * FROM dorm_booking.booking_rules WHERE organization_id=:org",org=offer['organization_id'])
        today=clock_date(db)
        if not rule or not today+timedelta(days=rule['start_min_days'])<=body.check_in<=today+timedelta(days=rule['start_max_days']):
            fail('Выбранная дата не соответствует правилам хостела',409)
        if category=='PAID' and finish>add_calendar_months(body.check_in,rule['paid_max_months']):
            fail('Срок размещения превышает допустимый срок хостела',409)
        if category=='GUEST' and (finish-body.check_in).days>rule['guest_max_days']:
            fail('Срок размещения превышает допустимый гостевой срок хостела',409)
    if body.mode == 'EXACT_BED':
        if not scalar(db, 'SELECT dorm_booking.bed_allowed_for_gender(:bed, :gender)',
                      bed=body.offer_id, gender=u.get('gender')):
            fail('Это койко-место не предназначено для вашего пола', 409)
        ready = scalar(db, """SELECT EXISTS (
           SELECT 1 FROM dorm_booking.beds b
           JOIN dorm_booking.rooms r ON r.id=b.room_id AND r.status='ACTIVE'
           JOIN dorm_booking.floors f ON f.id=r.floor_id AND f.status='ACTIVE'
           JOIN dorm_booking.buildings bu ON bu.id=r.building_id AND bu.status='ACTIVE'
           JOIN dorm_booking.organizations org ON org.id=bu.organization_id
           LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id
           WHERE b.id=:bed AND b.status='ACTIVE'
             AND (bl.id IS NULL OR bl.status='ACTIVE')
             AND org.status='ACTIVE' AND org.platform_blocked_at IS NULL
             AND NOT EXISTS(SELECT 1 FROM dorm_booking.gpb_active_bed_holds h WHERE h.bed_id=b.id
                 AND daterange(h.check_in,h.check_out,'[)') && daterange(CAST(:start AS date),CAST(:finish AS date),'[)'))
             AND NOT EXISTS(SELECT 1 FROM dorm_booking.bed_periods bp
                 WHERE bp.bed_id=b.id
                 AND (bp.status='ACTIVE' OR EXISTS(SELECT 1 FROM dorm_booking.bookings bk
                     WHERE bk.bed_period_id=bp.id AND bk.status IN ('PENDING_ADMIN','CONFIRMED')))
                 AND daterange(bp.check_in_date,bp.check_out_date,'[)')
                   && daterange(CAST(:start AS date),CAST(:finish AS date),'[)')))
           """,bed=body.offer_id,start=body.check_in,finish=finish)
        if not ready:
            fail('Это место уже забронировано на выбранные даты или сейчас недоступно',409)
    if body.mode == 'QUOTA':
        allowed = scalar(db, """SELECT (q.gender_policy='ANY' OR q.gender_policy=:gender)
             AND (bu.gender_policy IS NULL OR bu.gender_policy='ANY' OR bu.gender_policy=:gender)
             FROM dorm_booking.quota_pools q JOIN dorm_booking.buildings bu ON bu.id=q.building_id
             WHERE q.id=:pool""", pool=body.offer_id, gender=u.get('gender'))
        if not allowed:
            fail('Этот пул не предназначен для вашего пола', 409)
        free_slot = scalar(db, """SELECT EXISTS(
             SELECT 1 FROM dorm_booking.gpb_free_quota_slots(:pool,CAST(:start AS date),CAST(:finish AS date)))
             """, pool=body.offer_id,start=body.check_in,finish=finish)
        if not free_slot:
            fail('На выбранные даты в пуле уже нет свободных мест', 409)
        physical_available = scalar(db, """SELECT q.inventory_mode <> 'PHYSICAL' OR EXISTS (
             SELECT 1 FROM dorm_booking.gpb_free_quota_beds(q.id,CAST(:start AS date),CAST(:finish AS date),CAST(:gender AS varchar)))
             FROM dorm_booking.quota_pools q WHERE q.id=:pool""",
             pool=body.offer_id,gender=u.get('gender'),start=body.check_in,finish=finish)
        if not physical_available:
            fail('На выбранные даты нет свободных физических мест, подходящих вам по полу', 409)
    tariff_id = selected_tariff_id if selected_tariff_id is not None else scalar(db,"""SELECT dorm_booking.assigned_tariff_id(
        :mode,:item,:org,:building,:comfort,CAST(:capacity AS smallint),:occupant,:citizenship,:start)
        """,mode=body.mode,item=body.offer_id,org=offer['organization_id'],
        building=offer['building_id'],comfort=offer['comfort_category_id'],
        capacity=offer['capacity'],occupant=category,citizenship=citizenship,
        start=body.check_in)
    if tariff_id is None:
        fail('Для пользователя не настроен подходящий тариф',409)
    tariff=row(db,'SELECT amount,billing_unit FROM dorm_booking.tariffs WHERE id=:id',id=tariff_id)
    days=(finish-body.check_in).days
    stay=(Decimal(tariff['amount'])*Decimal(days)/(Decimal(30) if tariff['billing_unit']=='MONTH' else Decimal(1))).quantize(Decimal('0.01'),rounding=ROUND_HALF_UP)
    fee=row(db,'''SELECT * FROM dorm_booking.calculate_booking_fee_for_booking(
       :org, :stay, :tariff, :cat, :cit, :unit)''',
       org=offer['organization_id'],stay=stay,tariff=tariff['amount'],
       cat=category,cit=citizenship,unit=tariff['billing_unit'])
    building_photo=row(db,"SELECT name AS building_name FROM dorm_booking.buildings WHERE id=:id",id=offer['building_id']) or {}
    images=accommodation_images(db, offer['organization_id'], offer['comfort_category_id'],
                               body.offer_id if body.mode=='EXACT_BED' else None, offer['building_id'])
    return {'tariff_id':tariff_id, 'booking_organization_id':offer['organization_id'], 'building_name':building_photo.get('building_name'),
            'photo_url':images[0]['relative_path'] if images else None,'photos':images,
            'monthly_amount':float(tariff['amount']),'tariff_unit':tariff['billing_unit'],
            'stay_amount':float(stay),'booking_amount':float(fee['result_amount']),
            **booking_offset_quote(db,u,fee['result_amount']),
            'mode':fee['mode'],'coefficient':float(fee['coefficient']) if fee['coefficient'] is not None else None,
            'cancellation_hours':booking_cancel_hours(db,offer['organization_id']), 'check_out':finish}


# Gazprombank test-mode acquiring. The order is independent of the reservation:
# no confirmed booking may exist until the bank confirms successful preauthorization.
class GPBStartIn(BookingIn):
    request_id: str = Field(min_length=36,max_length=36)
    expected_amount_minor: int = Field(ge=0,le=999999999999)
    expected_cancellation_hours: Optional[Decimal] = Field(default=None,ge=MIN_CANCELLATION_HOURS,le=MAX_CANCELLATION_HOURS,max_digits=5,decimal_places=2)


class GPBBundleStartIn(BookingBundleIn):
    request_id: str = Field(min_length=36,max_length=36)
    expected_amount_minor: int = Field(ge=0,le=999999999999)
    expected_cancellation_hours: Optional[Decimal] = Field(default=None,ge=MIN_CANCELLATION_HOURS,le=MAX_CANCELLATION_HOURS,max_digits=5,decimal_places=2)


def booking_cancel_hours(db, organization_id):
    return scalar(db,"SELECT cancellation_hours FROM dorm_booking.booking_rules WHERE organization_id=:org",org=organization_id) or DEFAULT_CANCELLATION_HOURS


def gpb_identity(u):
    return f"student:{u['organization_id']}:{u['login'].lower()}" if u['role']=='STUDENT' else f"guest:{u['id']}"


def gpb_require_enabled():
    if not GPB.enabled: fail('Тестовая оплата Газпромбанка отключена.',503)


def gpb_user(db, order):
    return row(db,"""SELECT u.*,o.organization_type FROM dorm_booking.users u
      JOIN dorm_booking.organizations o ON o.id=u.organization_id
      WHERE u.id=:id AND u.organization_id=:org AND u.role IN ('STUDENT','GUEST')
      AND u.status='ACTIVE' AND u.deleted_at IS NULL AND o.status='ACTIVE' AND o.platform_blocked_at IS NULL""",
      id=order['owner_user_id'],org=order['organization_id'])


def gpb_lock_checkout_quota(db,pool,start,finish,gender,preferred=None):
    try:
        return scalar(db,"""SELECT dorm_booking.gpb_select_checkout_quota(
            :pool,CAST(:start AS date),CAST(:finish AS date),CAST(:gender AS varchar),CAST(:preferred AS jsonb))""",
            pool=pool,start=start,finish=finish,gender=gender,
            preferred=json.dumps(preferred) if preferred is not None else None)
    except SQLAlchemyError as exc:
        if gpb_sqlstate(exc)=='23P01':
            fail('На выбранные даты в пуле уже нет свободных мест',409)
        raise


def gpb_quote_order(db,u,body,request=None,checkout_beds=None,checkout_quota=None):
    if request is not None:gpb_trace_stage(request,'quote_permission')
    require_student_booking_permission(db,u,lock=True)
    if body.mode not in ('EXACT_BED','QUOTA'): fail('Неверный способ бронирования',422)
    if request is not None:gpb_trace_stage(request,'quote_active_booking')
    if u['role']=='STUDENT':
        if scalar(db,"""SELECT EXISTS(SELECT 1 FROM dorm_booking.bookings bk
          JOIN dorm_booking.users p ON p.id=bk.person_user_id
          WHERE p.organization_id=:org AND lower(p.login)=lower(:login) AND p.role='STUDENT'
          AND bk.status IN ('PENDING_ADMIN','CONFIRMED') AND bk.actual_check_in_at IS NULL)""",org=u['organization_id'],login=u['login']):
            fail('У этого логина уже есть действующая бронь без заселения.',409)
    if request is not None:gpb_trace_stage(request,'quote_rate')
    q=quote(QuoteInput(mode=body.mode,offer_id=body.offer_id,check_in=body.check_in,check_out=body.check_out,
                       student_card_id=body.student_card_id),db,u)
    if request is not None:gpb_trace_stage(request,'quote_offer')
    building_id=require_guest_offer(db,u,body.mode,body.offer_id)
    if u['role']=='GUEST':
        if request is not None:gpb_trace_stage(request,'quote_guest_period')
        finish,_=booking_period_for_person(db,u,body.check_in,body.check_out,
                                        host_org_id=partner_host_id(db,u,building_id))
        validate_guest_booking_period(db,u,body.check_in,finish,body.guest_access_id)
    if request is not None:gpb_trace_stage(request,'quote_arrival_slot')
    reserve_arrival_slot(db,arrival_organization(db,building_id),body.check_in,body.arrival_time)
    if checkout_beds is not None and body.mode=='EXACT_BED':
        checkout_beds.append({'bed_id':int(body.offer_id),'check_in':body.check_in.isoformat(),
                              'check_out':q['check_out'].isoformat()})
    if checkout_quota is not None and body.mode=='QUOTA':
        if request is not None:gpb_trace_stage(request,'quote_quota_lock')
        reserved=gpb_lock_checkout_quota(db,int(body.offer_id),body.check_in,q['check_out'],
                                         u.get('gender'),dict(checkout_quota) or None)
        checkout_quota.clear()
        checkout_quota.update(reserved)
    return minor_units(q['booking_amount']),q['booking_organization_id']


def gpb_draft_model(kind,draft):
    if kind=='SINGLE':return BookingIn(**draft)
    if kind=='BUNDLE':return BookingBundleIn(**draft)
    raise ValueError('Unknown payment draft')


def gpb_quote_draft(db,u,kind,draft,request=None,checkout_beds=None,checkout_quota=None):
    body=gpb_draft_model(kind,draft)
    if kind=='SINGLE':
        if checkout_quota is not None:return gpb_quote_order(db,u,body,request,checkout_beds,checkout_quota)
        if checkout_beds is not None:return gpb_quote_order(db,u,body,request,checkout_beds)
        return gpb_quote_order(db,u,body) if request is None else gpb_quote_order(db,u,body,request)
    roles(u,'STUDENT')
    # Preview uses the same login → arrival → bed lock ordering as actual creation.
    if request is not None:gpb_trace_stage(request,'quote_bundle')
    q=bundle_reserve(db,body,u,preview=True,validate_arrival=True,checkout_beds=checkout_beds)
    if not q['ready']:fail('Места или участники общей заявки больше недоступны. Проверьте выбор.',409)
    return minor_units(q['booking_amount']),q['booking_organization_id']


def gpb_create_target(db,u,kind,draft,amount,host,background_tasks=None,*,commit=False):
    body=gpb_draft_model(kind,draft)
    if kind=='SINGLE':
        result=_create_booking(body,background_tasks,db,u,commit=commit,expected_minor=amount,expected_host=host)
        return {'booking_id':result['id']}
    roles(u,'STUDENT')
    with db.begin_nested():
        result=bundle_reserve(db,body,u,preview=False)
        if not result['ready']:fail('Места или участники общей заявки больше недоступны.',409)
        # Compare the authoritative total of all committed-to-be booking lines,
        # not a frontend total or the initiator's individual booking fee.
        if minor_units(result['booking_amount'])!=amount or result['booking_organization_id']!=host:
            fail('Стоимость или организация размещения изменилась. Требуется новая оплата.',409)
        events=bundle_events(db,result['id'],[],'/api/booking-bundles')
    if commit:
        db.commit()
        for event in events:_schedule_onec_system_event(background_tasks,event)
    return {'bundle_id':result['id']}


def gpb_visible(order):
    return {'order_id':order['id'],'status':order['state'],'booking_id':order.get('booking_id'),'bundle_id':order.get('bundle_id'),
            'registration_received':order.get('rp_first_received_at') is not None,
            'cancellation_seconds':order.get('cancellation_seconds'),
            'amount_minor':order['amount_minor'],'currency':'RUB','capture_due_at':order.get('capture_due_at'),
            'failure_code':order.get('last_error') if order['state']=='FAILED' and order.get('last_error') in
                ('BANK_DECLINED','CHECKOUT_EXPIRED','CHECKOUT_SUPERSEDED') else None,
            'expires_at':order.get('expires_at'),'message':{
                'AWAITING':'Ожидаем подтверждения банка.',
                'HELD':'Блокировка средств подтверждена. Бронирование оформлено.',
                'CAPTURE_PENDING':'Банк обрабатывает завершение оплаты.',
                'CAPTURED':'Оплата подтверждена.',
                'RELEASE_PENDING':'Отправляем в банк запрос на снятие блокировки. Дождитесь подтверждения.',
                'RELEASED':'Банк подтвердил отмену платежа или возврат.',
                'FAILED':'Оплата не прошла или время оформления истекло.',
                'REVIEW':'Статус требует сверки с банком. Повторно не оплачивайте.',
            }.get(order['state'],'Ожидаем подтверждения банка.')}


@app.get('/api/payments/config')
def payment_config(u:dict=Depends(current_user)):
    roles(u,'STUDENT','GUEST')
    return {'provider':'gpb_test' if GPB.enabled else 'legacy',
            'enabled':GPB.enabled,'bundle_payment_enabled':True}


@app.post('/api/payments/gpb/start')
def gpb_start(body:GPBStartIn,background_tasks:BackgroundTasks,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    return gpb_start_order(body,'SINGLE',background_tasks,db,u)


@app.post('/api/payments/gpb/bundle/start')
def gpb_start_bundle(body:GPBBundleStartIn,background_tasks:BackgroundTasks,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'STUDENT')
    return gpb_start_order(body,'BUNDLE',background_tasks,db,u)


def gpb_start_order(body,kind,background_tasks,db,u):
    roles(u,'STUDENT','GUEST');gpb_require_enabled()
    if kind=='BUNDLE':roles(u,'STUDENT')
    try:
        if str(uuid.UUID(body.request_id))!=body.request_id.lower(): raise ValueError()
    except (ValueError,AttributeError):
        fail('Некорректный идентификатор запроса.',422)
    identity=gpb_identity(u)
    draft=gpb_draft_model(kind,body.model_dump()).model_dump(mode='json')
    def same_request(p):
        return (p['draft_kind']==kind and p['draft']==draft and
                p['amount_minor']==body.expected_amount_minor and
                (body.expected_cancellation_hours is None or
                 cancellation_seconds(body.expected_cancellation_hours)==p['cancellation_seconds']))
    try:
        # Serialize checkout-start requests only (distinct from booking and
        # worker locks), so parallel browser requests cannot create two orders.
        db.execute(text("SELECT pg_advisory_xact_lock(hashtext('gpb-checkout'),hashtext(:identity))"),{'identity':identity})
        db.execute(text("""UPDATE dorm_booking.gpb_payment_orders SET state='FAILED',last_error='CHECKOUT_EXPIRED',
            updated_at=clock_timestamp() WHERE identity_key=:identity AND state='AWAITING'
            AND bank_token IS NULL AND expires_at<=clock_timestamp()"""),{'identity':identity})
        old=row(db,"""SELECT * FROM dorm_booking.gpb_payment_orders
            WHERE identity_key=:identity AND request_id=:req FOR UPDATE""",identity=identity,req=body.request_id)
        reuse=None
        supersede=None
        if old:
            # An identical request with a known bank outcome is idempotent.
            if not same_request(old):
                fail('Параметры оплаты изменились. Создайте новый запрос.',409)
            if old['state']!='AWAITING' or old['bank_token']:
                result=gpb_visible(old);db.commit();return result
            reuse=old
        else:
            existing=row(db,"""SELECT * FROM dorm_booking.gpb_payment_orders
              WHERE identity_key=:identity AND booking_id IS NULL AND bundle_id IS NULL
                AND state IN ('AWAITING','RELEASE_PENDING','REVIEW')
              ORDER BY created_at DESC LIMIT 1 FOR UPDATE""",identity=identity)
            if existing:
                if existing['state']=='AWAITING' and existing['bank_token'] and same_request(existing):
                    result=gpb_visible(existing);db.commit();return result
                elif (existing['state']=='AWAITING' and not existing['bank_token']
                      and not existing.get('authorized_at') and not existing.get('rp_first_received_at')):
                    # CPA must commit a bank token before accepting payment.
                    # A new logical checkout may replace an unbound
                    # order only while this row is locked. If CPA wins the
                    # lock, its token will instead prevent replacement.
                    supersede=existing
                else:
                    fail('У вас есть незавершённая операция оплаты. Дождитесь результата или обратитесь в администрацию. Проверьте её в разделе «Мои бронирования».',409)
        # ALL local eligibility/arrival/price checks precede any bank call or
        # payment order insert, including retries of unbound orders.
        if reuse or supersede:
            # Exempt the locked old order only; an invalid replacement rolls back.
            db.execute(text("SELECT set_config('dorm_booking.gpb_checkout_order',:id,true)"),
                       {'id':(reuse or supersede)['id']})
        checkout_beds=[]
        checkout_quota=None
        if kind=='SINGLE' and draft.get('mode')=='QUOTA':
            checkout_quota={}
            amount,host=gpb_quote_draft(db,u,kind,draft,None,checkout_beds,checkout_quota)
            if not checkout_quota:
                fail('Не удалось зарезервировать место в пуле.',409)
        else:
            amount,host=gpb_quote_draft(db,u,kind,draft,None,checkout_beds)
        if checkout_beds:
            try:
                db.execute(text("SELECT dorm_booking.gpb_lock_checkout_beds(CAST(:beds AS jsonb))"),
                           {'beds':json.dumps(checkout_beds)})
            except SQLAlchemyError as exc:
                if gpb_sqlstate(exc)=='23P01':
                    fail('Койко-место уже забронировано или ожидает оплаты другим пользователем. Выберите другое место.',409)
                raise
        if amount!=body.expected_amount_minor:fail('Стоимость изменилась. Обновите страницу оформления и проверьте сумму.',409)
        seconds=cancellation_seconds(booking_cancel_hours(db,host))
        if body.expected_cancellation_hours is not None and cancellation_seconds(body.expected_cancellation_hours)!=seconds:
            fail('Срок отмены изменился. Обновите страницу оформления и проверьте условия.',409)
        if reuse and (reuse['host_organization_id']!=host or reuse['cancellation_seconds']!=seconds):
            fail('Условия оплаты изменились. Обновите страницу оформления и проверьте условия.',409)
        if amount>0:GPB.check_permissions()
        if supersede:
            db.execute(text("""UPDATE dorm_booking.gpb_payment_orders SET state='FAILED',last_error='CHECKOUT_SUPERSEDED',
                updated_at=clock_timestamp() WHERE id=:id AND state='AWAITING'
                AND bank_token IS NULL AND booking_id IS NULL AND bundle_id IS NULL"""),{'id':supersede['id']})
        if reuse:
            if reuse['expires_at']<=scalar(db,'SELECT clock_timestamp()'):
                db.execute(text("""UPDATE dorm_booking.gpb_payment_orders SET state='FAILED',last_error='CHECKOUT_EXPIRED',
                    updated_at=clock_timestamp() WHERE id=:id AND bank_token IS NULL"""),{'id':reuse['id']})
                reuse={**reuse,'state':'FAILED'}
                result=gpb_visible(reuse);db.commit();return result
            if checkout_beds:
                db.execute(text("UPDATE dorm_booking.gpb_payment_orders SET checkout_beds=CAST(:beds AS jsonb) WHERE id=:id"),
                           {'beds':json.dumps(checkout_beds),'id':reuse['id']})
            if checkout_quota is not None:
                db.execute(text("UPDATE dorm_booking.gpb_payment_orders SET checkout_quota=CAST(:quota AS jsonb) WHERE id=:id"),
                           {'quota':json.dumps(checkout_quota),'id':reuse['id']})
            result={**gpb_visible(reuse),'payment_url':GPB.hosted_url(reuse['id'])}
            db.commit();return result
        if amount==0:
            target=gpb_create_target(db,u,kind,draft,0,host,background_tasks,commit=True)
            return {'status':'FREE',**target}
        order_id=secrets.token_hex(16)
        p=row(db,"""INSERT INTO dorm_booking.gpb_payment_orders
          (id,owner_user_id,organization_id,host_organization_id,identity_key,request_id,draft_kind,draft,amount_minor,cancellation_seconds,next_attempt_at,checkout_beds,checkout_quota)
          VALUES(:id,:uid,:org,:host,:identity,:req,:kind,CAST(:draft AS jsonb),:amount,:seconds,clock_timestamp()+interval '15 minutes',CAST(:beds AS jsonb),CAST(:quota AS jsonb))
          RETURNING *""",id=order_id,uid=u['id'],org=u['organization_id'],host=host,identity=identity,
          req=body.request_id,kind=kind,draft=json.dumps(draft,ensure_ascii=False),amount=amount,seconds=seconds,beds=json.dumps(checkout_beds),
          quota=json.dumps(checkout_quota) if checkout_quota is not None else None)
        result={**gpb_visible(p),'payment_url':GPB.hosted_url(order_id)}
        gpb_audit(db,p,'START','INFO','ORDER_CREATED')
        db.commit();return result
    except HTTPException:
        db.rollback();raise
    except BankError as exc:
        db.rollback()
        try:
            gpb_audit(db,{'identity_key':identity,'organization_id':u['organization_id']},'START','ERROR',str(exc))
            db.commit()
        except Exception:
            db.rollback()
        fail('Не удалось проверить доступ к тестовому магазину Газпромбанка. Оплата не начата. Обратитесь к администратору.',503)
    except SQLAlchemyError as exc:
        db.rollback();raise wrap_db_error(exc)


@app.get('/api/payments/gpb/mine')
def gpb_payment_history(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'STUDENT','GUEST')
    params={'org':u['organization_id'],'identity':gpb_identity(u)}
    # No financial calls or mutations: read the already durable payment orders.
    # Linked orders are merged into their existing booking/group card by the UI.
    # Old records retain the order even if inventory was renamed or deleted.
    payments=rows(db,"""SELECT p.id AS order_id,p.state,p.amount_minor,p.created_at,
        p.expires_at,p.updated_at,p.last_error,p.draft_kind,p.booking_id,p.bundle_id,p.capture_due_at,p.attempts,
        p.draft->>'mode' AS mode,p.draft->>'kind' AS kind,
        p.draft->>'whole_room' AS whole_room,p.draft->>'check_in' AS check_in,
        p.draft->>'check_out' AS check_out,p.draft->>'arrival_time' AS arrival_time,
        COALESCE(bu.name,qbu.name) AS building_name,
        COALESCE(c.name,qc.name) AS category_name,r.room_number,b.bed_number,
        p.host_organization_id AS organization_id,COALESCE(bu.id,qbu.id) AS building_id,
        COALESCE(c.id,qc.id) AS category_id,b.id AS bed_id
      FROM dorm_booking.gpb_payment_orders p
      LEFT JOIN dorm_booking.beds b ON (p.draft_kind='BUNDLE' OR p.draft->>'mode'='EXACT_BED')
        AND b.organization_id=p.host_organization_id
        AND b.id=CASE WHEN (p.draft->>'offer_id') ~ '^[0-9]{1,18}$' THEN (p.draft->>'offer_id')::bigint END
      LEFT JOIN dorm_booking.rooms r ON r.id=b.room_id
      LEFT JOIN dorm_booking.buildings bu ON bu.id=r.building_id
      LEFT JOIN dorm_booking.comfort_categories c ON c.id=r.comfort_category_id
      LEFT JOIN dorm_booking.quota_pools q ON p.draft_kind='SINGLE' AND p.draft->>'mode'='QUOTA'
        AND q.organization_id=p.host_organization_id
        AND q.id=CASE WHEN (p.draft->>'offer_id') ~ '^[0-9]{1,18}$' THEN (p.draft->>'offer_id')::bigint END
      LEFT JOIN dorm_booking.buildings qbu ON qbu.id=q.building_id
      LEFT JOIN dorm_booking.comfort_categories qc ON qc.id=q.comfort_category_id
      WHERE p.organization_id=:org AND p.identity_key=:identity
        AND NOT (p.state='FAILED' AND COALESCE(p.last_error,'') IN ('START_REJECTED','START_UNAVAILABLE')
          AND p.bank_token IS NULL AND p.booking_id IS NULL AND p.bundle_id IS NULL
          AND p.authorized_at IS NULL AND p.capture_due_at IS NULL
          AND p.rp_first_received_at IS NULL AND p.rp_acknowledged_at IS NULL
          AND p.draft->>'checkout_request_id' IS NOT NULL)
      ORDER BY p.created_at DESC,p.id DESC""",**params)
    attach_accommodation_media(db,payments)
    for p in payments:
        # Only a small fixed vocabulary of client-safe error reasons.
        code=p.pop('last_error',None)
        p['failure_code']=code if code in ('CHECKOUT_EXPIRED','BANK_DECLINED','BOOKING_UNAVAILABLE',
            'OWNER_UNAVAILABLE','CHECKOUT_EXPIRED_AFTER_HOLD','UNEXPECTED_ONE_STAGE','BANK_ALREADY_REVERSED',
            'CHECKOUT_SUPERSEDED') else None
        p['history_id']='payment:'+p['order_id']
        p['source']='PAYMENT'
        p.pop('attempts',None)
    return payments


@app.get('/api/payments/gpb/{order_id}')
def gpb_payment_status(order_id:str,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'STUDENT','GUEST');gpb_require_enabled()
    if not ORDER_RE.fullmatch(order_id):fail('Платёж не найден',404)
    p=row(db,"SELECT * FROM dorm_booking.gpb_payment_orders WHERE id=:id AND identity_key=:identity",id=order_id,identity=gpb_identity(u))
    if not p:fail('Платёж не найден',404)
    return gpb_visible(p)


def gpb_xml(kind,ok,description='OK',order=None):
    import xml.etree.ElementTree as ET
    root=ET.Element(kind)
    result=ET.SubElement(root,'result')
    ET.SubElement(result,'code').text='1' if ok else '2'
    ET.SubElement(result,'desc').text=description
    if ok and order is not None:
        ET.SubElement(root,'merchant-trx').text=order['id']
        purchase=ET.SubElement(root,'purchase')
        ET.SubElement(purchase,'shortDesc').text='Бронирование места'
        ET.SubElement(purchase,'longDesc').text='Бронирование места в общежитии'
        account=ET.SubElement(purchase,'account-amount')
        ET.SubElement(account,'id').text=GPB.account
        ET.SubElement(account,'amount').text=str(order['amount_minor'])
        ET.SubElement(account,'currency').text='643'
        ET.SubElement(account,'exponent').text='2'
    return Response(content=ET.tostring(root,encoding='utf-8',xml_declaration=True),
                    media_type='application/xml',headers={'Cache-Control':'no-store'})


def gpb_basic_valid(request):
    if not GPB.callback_user:return True
    expected='Basic '+base64.b64encode((GPB.callback_user+':'+GPB.callback_password).encode()).decode()
    return hmac.compare_digest(request.headers.get('authorization','').encode('utf-8'),expected.encode('utf-8'))


def gpb_diag_call(action,trace):
    try:
        return getattr(gpb_callback_diagnostics,action)(trace)
    except Exception:
        # Diagnostic code cannot affect payment processing.
        try:gpb_callback_diagnostics.note_internal_failure()
        except Exception:pass
        return False


def gpb_callback_fields(request):
    # Record only presence/count, booleans and one-way fingerprint; never values,
    # credentials, card fields, headers, raw query, body or XML.
    q=request.query_params
    counts={label:('missing' if not q.getlist(key) else
                   'single' if len(q.getlist(key))==1 else 'duplicate')
            for label,key in (('order_id','o.order_id'),('merchant_id','merch_id'),('transaction_id','trx_id'))}
    oid,merchant,token=q.get('o.order_id'),q.get('merch_id'),q.get('trx_id')
    auth=gpb_basic_valid(request)
    merchant_match=hmac.compare_digest((merchant or '').encode('utf-8'),GPB.merchant.encode('utf-8'))
    order_valid=bool(ORDER_RE.fullmatch(oid or ''))
    token_valid=bool(TOKEN_RE.fullmatch(token or ''))
    trace=getattr(request.state,'gpb_callback_trace',None)
    if trace is not None:
        trace['checks']={'field_counts':counts,'merchant_match':merchant_match,
            'basic_auth':('not_configured' if not GPB.callback_user else 'passed' if auth else 'failed'),
            'order_format_valid':order_valid,'transaction_format_valid':token_valid}
        # Only a one-way fingerprint, even for an authenticated request.
        if auth and merchant_match and token_valid and counts['transaction_id']=='single':
            trace['bank_fingerprint']=bank_fingerprint(token)
        gpb_diag_call('progress',trace)
    if not (all(v=='single' for v in counts.values()) and auth and merchant_match and order_valid and token_valid):
        return None
    return oid,token


# Console trace is optional. Persistent audit is independent of it and of
# booking/financial transactions. Can be disabled without changing payment logic.
GPB_CALLBACK_TRACE = os.environ.get('GPB_CALLBACK_TRACE', '').strip().lower() == 'true'
GPB_PLATFORM_DIAGNOSTICS = os.environ.get('GPB_PLATFORM_DIAGNOSTICS', 'true').strip().lower() in ('true','1','yes')
gpb_callback_diagnostics=CallbackDiagnostics(enabled=GPB_PLATFORM_DIAGNOSTICS)
_GPB_CALLBACK_PATHS = {
    '/gpb/checkAvail.html': 'CPA', '/api/gpb/checkAvail.html': 'CPA',
    '/gpb/paymentReg.html': 'RP', '/api/gpb/paymentReg.html': 'RP',
}


_gpb_audit_engine=None

def gpb_write_callback_events(batch):
    # Independent connection and transaction. Called ONLY by the bounded
    # diagnostic writer, never by the bank callback, no financial API calls.
    global _gpb_audit_engine
    if _gpb_audit_engine is None:
        _gpb_audit_engine=create_engine(DATABASE_URL,pool_pre_ping=True,future=True,
            pool_size=1,max_overflow=0,pool_timeout=2,connect_args={'connect_timeout':3})
    records=[{**entry,'details':json.dumps(entry['details'],ensure_ascii=False)} for entry in batch]
    with _gpb_audit_engine.begin() as connection:
        connection.execute(text("SET LOCAL statement_timeout = '2s'"))
        connection.execute(text("SET LOCAL lock_timeout = '500ms'"))
        connection.execute(text("""INSERT INTO dorm_booking.activity_logs
            (organization_id,actor_user_id,event_type,entity_type,entity_id,result,message,details,created_at)
            VALUES(NULL,NULL,:event,'gpb_payment_orders',NULL,:result,:message,CAST(:details AS jsonb),:created_at)"""),records)


class GPBCallbackTraceMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        path=scope.get('path','')
        kind=_GPB_CALLBACK_PATHS.get(path)
        exact=kind is not None
        expected=path if exact else next((p for p in _GPB_CALLBACK_PATHS if p.lower()==path.rstrip('/').lower()),None)
        if not kind and expected:kind=_GPB_CALLBACK_PATHS[expected]
        if not kind and path.lower().startswith(('/gpb/','/api/gpb/')):kind='UNKNOWN'
        if scope.get('type') != 'http' or not kind or not (GPB_CALLBACK_TRACE or gpb_callback_diagnostics.enabled):
            await self.app(scope, receive, send)
            return
        started=perf_counter()
        method=scope.get('method')
        trace={'id':secrets.token_hex(6),'kind':kind,'path':expected or 'unrecognized_gpb_path',
               'path_exact':exact,
               'method':method if method in ('GET','POST','HEAD','OPTIONS') else 'OTHER',
               'started':started,'stage':'ingress','stage_at':started,'stage_times_ms':[],
               'result':'not_set','code':'-','http_status':None,'response_started':False,
               'body_sent':False,'body_bytes':0,'elapsed_ms':0}
        scope.setdefault('state',{})['gpb_callback_trace']=trace
        trace['persist']=gpb_diag_call('begin',trace)
        if GPB_CALLBACK_TRACE:
            logger.warning('GPB CALLBACK received id=%s kind=%s method=%s',trace['id'],kind,trace['method'])

        async def traced_send(message):
            if message.get('type')=='http.response.start':
                trace['http_status']=message.get('status')
                for k,v in message.get('headers',()):
                    if k.lower()==b'location':trace['redirect_location_present']=True
                    if k.lower()==b'content-type':
                        value=v.split(b';',1)[0].strip().lower()
                        trace['content_type']=value.decode('ascii') if value in (
                            b'application/xml',b'text/xml',b'application/json',b'text/plain',b'text/html') else 'other'
                # Header accepted by ASGI, not proof of receipt at the bank.
                await send(message)
                trace['response_started']=True
            elif message.get('type')=='http.response.body':
                await send(message)
                trace['body_bytes']+=len(message.get('body',b''))
                if not message.get('more_body',False):trace['body_sent']=True
            else:
                await send(message)

        error='-'
        try:
            await self.app(scope,receive,traced_send)
        except BaseException as exc:
            error=type(exc).__name__
            trace['exception_type']=error if error in ('ValueError','TypeError','KeyError','CancelledError',
                'TimeoutError','ConnectionError','RuntimeError','HTTPException','SQLAlchemyError') else 'Other'
            trace['failed_stage']=trace.get('failed_stage') or trace['stage']
            trace['sqlstate']=gpb_sqlstate(exc)
            trace['result']='connection_cancelled' if error=='CancelledError' else 'handler_exception'
            raise
        finally:
            now=perf_counter()
            trace['stage_times_ms'].append((trace['stage'],int((now-trace['stage_at'])*1000)))
            trace['elapsed_ms']=int((now-trace['started'])*1000)
            if trace['result']=='not_set':
                status=trace.get('http_status') or 0
                trace['result']='http_rejected' if status>=400 else 'http_redirect' if 300<=status<400 else 'response_not_generated'
            if not trace['body_sent'] and trace['result'] not in ('handler_exception','connection_cancelled'):
                trace['failed_stage']=trace.get('failed_stage') or trace['stage']
                trace['result']='response_incomplete'
            gpb_diag_call('finish',trace)
            if GPB_CALLBACK_TRACE:
                logger.warning('GPB CALLBACK finished id=%s kind=%s http=%s xml_code=%s result=%s '
                    'body_sent=%s elapsed_ms=%d stages_ms=%s error=%s',
                    trace['id'],kind,trace['http_status'],trace['code'],trace['result'],trace['body_sent'],
                    trace['elapsed_ms'],','.join(f'{stage}:{ms}' for stage,ms in trace['stage_times_ms']),error)


def gpb_trace_stage(request,stage):
    trace=getattr(request.state,'gpb_callback_trace',None)
    if trace is not None:
        now=perf_counter()
        trace['stage_times_ms'].append((trace['stage'],int((now-trace['stage_at'])*1000)))
        trace['stage']=stage;trace['stage_at']=now
        trace['elapsed_ms']=int((now-trace['started'])*1000)
        gpb_diag_call('progress',trace)
        if GPB_CALLBACK_TRACE and stage in ('db_order_lock','quote_and_arrival','db_commit'):
            logger.warning('GPB %s stage id=%s stage=%s elapsed_ms=%d',trace['kind'],trace['id'],stage,trace['elapsed_ms'])


def gpb_trace_order(request,p):
    trace=getattr(request.state,'gpb_callback_trace',None)
    if trace is not None and p:
        # Only a database-matched order ID, not arbitrary supplied identifiers.
        trace['order_id']=p.get('id');trace['order_state']=p.get('state')
        trace['bank_token_bound']=bool(p.get('bank_token'))
        trace['reconciliation_error']=p.get('last_error')
        gpb_diag_call('progress',trace)


def gpb_trace_failure(request,exc):
    trace=getattr(request.state,'gpb_callback_trace',None)
    if trace is not None:
        trace['failed_stage']=trace['stage']
        trace['sqlstate']=gpb_sqlstate(exc)
        trace['exception_type']='SQLAlchemyError' if isinstance(exc,SQLAlchemyError) else 'HTTPException' if isinstance(exc,HTTPException) else 'ValueError'
        gpb_diag_call('progress',trace)


def gpb_cpa_reply(request,kind,ok,reason,description='OK',order=None):
    trace=getattr(request.state,'gpb_callback_trace',None)
    if trace is not None:
        trace['result']=reason
        if not ok and not trace.get('failed_stage'):trace['failed_stage']=trace['stage']
    gpb_trace_stage(request,'xml_response')
    response=gpb_xml(kind,ok,description,order)
    if trace is not None:
        # Only mark XML formed AFTER serialization succeeded.
        trace['code']='1' if ok else '2'
    gpb_trace_stage(request,'asgi_send')
    return response


@app.get('/gpb/checkAvail.html',include_in_schema=False)
@app.get('/api/gpb/checkAvail.html',include_in_schema=False)
def gpb_check_available(request:Request,db:Session=Depends(db_session)):
    kind='payment-avail-response'
    p=None
    def reply(ok,reason,description='OK',order=None):
        # Do not commit any quote/availability side-effects on rejection.
        if not ok and not p and reason!='disabled':
            gpb_audit_unbound(db,'CPA',reason)
        if p and not ok:
            db.rollback()
            try:
                gpb_audit(db,p,'CPA','ERROR',reason)
                db.commit()
            except Exception:
                db.rollback()
        return gpb_cpa_reply(request,kind,ok,reason,description,order)
    gpb_trace_stage(request, 'validate')
    if not GPB.enabled:return reply(False,'disabled','Unavailable')
    args=gpb_callback_fields(request)
    if not args:return reply(False,'invalid_fields_or_auth','Invalid request')
    oid,token=args
    try:
        gpb_trace_stage(request, 'db_order_lock')
        p=row(db,"SELECT * FROM dorm_booking.gpb_payment_orders WHERE id=:id FOR UPDATE",id=oid)
        gpb_trace_order(request,p)
        if not p:
            return reply(False,'order_not_found','Order unavailable')
        if p['state']!='AWAITING':
            return reply(False,'order_not_awaiting','Order unavailable')
        if p['expires_at']<=scalar(db,'SELECT clock_timestamp()'):
            return reply(False,'order_expired','Order unavailable')
        if p['bank_token'] not in (None,token):
            return reply(False,'token_mismatch','Order unavailable')
        if p['bank_token']==token:
            return reply(True,'already_bound',order=p)
        gpb_trace_stage(request, 'db_user')
        user=gpb_user(db,p)
        if not user:return reply(False,'user_unavailable','Order unavailable')
        # Recheck all server-side booking conditions and price, never read amount
        # or bed identifiers from the browser or the callback.
        gpb_trace_stage(request, 'quote_and_arrival')
        if p.get('checkout_beds'):
            db.execute(text("SELECT set_config('dorm_booking.gpb_checkout_order',:id,true)"),{'id':p['id']})
            validated_beds=[]
            amount,host=gpb_quote_draft(db,user,p['draft_kind'],p['draft'],request,validated_beds)
            if sorted(validated_beds,key=lambda x:x['bed_id'])!=sorted(p['checkout_beds'],key=lambda x:x['bed_id']):
                return reply(False,'booking_period_changed','Order unavailable')
            # Serialize CPA binding with a new start at the expiry boundary.
            # A different order may have acquired these beds after the unbound
            # checkout deadline while this CPA was waiting. Never accept both.
            db.execute(text("SELECT dorm_booking.gpb_lock_checkout_beds(CAST(:beds AS jsonb))"),
                       {'beds':json.dumps(validated_beds)})
            if p['expires_at']<=scalar(db,'SELECT clock_timestamp()'):
                return reply(False,'order_expired','Order unavailable')
        elif p.get('checkout_quota'):
            db.execute(text("SELECT set_config('dorm_booking.gpb_checkout_order',:id,true)"),{'id':p['id']})
            validated_quota=dict(p['checkout_quota'])
            amount,host=gpb_quote_draft(db,user,p['draft_kind'],p['draft'],request,None,validated_quota)
            if validated_quota!=p['checkout_quota']:
                return reply(False,'booking_period_changed','Order unavailable')
            if p['expires_at']<=scalar(db,'SELECT clock_timestamp()'):
                return reply(False,'order_expired','Order unavailable')
        elif p['draft_kind']=='SINGLE' and p['draft'].get('mode')=='QUOTA':
            return reply(False,'quota_reservation_missing','Order unavailable')
        else:
            amount,host=gpb_quote_draft(db,user,p['draft_kind'],p['draft'],request)
        if amount!=p['amount_minor'] or host!=p['host_organization_id']:
            return reply(False,'price_or_provider_changed','Price or provider changed')
        gpb_trace_stage(request, 'db_bind_token')
        db.execute(text("""UPDATE dorm_booking.gpb_payment_orders SET bank_token=:token,
            updated_at=clock_timestamp(),next_attempt_at=clock_timestamp() WHERE id=:id"""),{'token':token,'id':oid})
        gpb_trace_stage(request, 'db_commit')
        gpb_audit(db,{**p,'bank_token':token},'CPA','SUCCESS','accepted')
        db.commit()
        gpb_trace_order(request,{**p,'bank_token':token})
        return reply(True,'accepted',order=p)
    except (HTTPException,SQLAlchemyError,ValueError) as exc:
        # Diagnostic only: same rollback, HTTP status and XML as v12.2.3.
        reason = gpb_db_code(exc) if isinstance(exc,(HTTPException,SQLAlchemyError)) else 'value_error'
        if isinstance(exc,HTTPException):
            detail=getattr(exc,'detail',None)
            if isinstance(detail,str):
                reason={
                    'У этого логина уже есть действующая бронь без заселения.':'active_booking',
                    'Выбранное время прибытия уже прошло. Выберите другое время.':'arrival_passed',
                    'Это время прибытия уже занято. Выберите другое время.':'arrival_taken',
                    'Места или участники общей заявки больше недоступны. Проверьте выбор.':'bundle_unavailable',
                    'Нет действующего согласия всех участников':'bundle_consent_missing',
                    'У этого логина уже есть действующая бронь без заселения. Сначала отмените её или заселитесь.':'active_booking',
                    'Это место уже забронировано на выбранные даты или сейчас недоступно':'bed_unavailable',
                    'Данное место недоступно для указанного пользователя':'bed_unavailable',
                    'Место недоступно':'bed_unavailable',
                    'Для пользователя не настроен подходящий тариф':'tariff_unavailable',
                    'Нет общего подходящего тарифа или периода проживания для всех выбранных мест.':'bundle_tariff_unavailable',
                    'Совместное бронирование доступно только студентам одного пола':'gender_mismatch',
                    'Это койко-место не предназначено для вашего пола':'gender_mismatch',
                    'Этот пул не предназначен для вашего пола':'gender_mismatch',
                    'На выбранные даты в пуле уже нет свободных мест':'bed_unavailable',
                    'На выбранные даты нет свободных физических мест, подходящих вам по полу':'bed_unavailable',
                    'Предложение не найдено':'offer_not_found',
                    'Предложение недоступно вашей организации':'offer_not_allowed',
                    'Койко-место недоступно вашей организации':'offer_not_allowed',
                    'Пул недоступен вашей организации':'offer_not_allowed',
                    'Для этого логина не найден студенческий билет. Обратитесь к администратору организации.':'student_card_missing',
                    'У пользователя не указана категория проживания или гражданство':'user_attributes_missing',
                    'Дата выезда должна быть позже даты заезда':'period_invalid',
                    'Выбранная дата не соответствует правилам хостела':'period_invalid',
                    'Срок размещения превышает допустимый срок хостела':'period_invalid',
                    'Срок размещения превышает допустимый гостевой срок хостела':'period_invalid',
                    'Период бронирования выходит за пределы подтверждённого гостевого доступа. Выберите даты в пределах срока действия разрешения.':'guest_period_unavailable',
                    'Для бронирования всей комнаты необходимо выбрать все её места':'room_selection_invalid',
                    'Количество мест превышает вместимость комнаты':'room_selection_invalid',
                    'Участники должны иметь разные логины':'room_selection_invalid',
                }.get(detail,reason)
                if detail.startswith('Студенту запрещено поселение:'):reason='settlement_blocked'
        gpb_trace_failure(request,exc)
        gpb_trace_stage(request, 'rollback')
        db.rollback()
        return reply(False,reason,'Order unavailable')


def gpb_can_acknowledge_registration(order):
    # RP itself never establishes success. A positive ACK means that a
    # bank-verified financial outcome was durably reconciled, even if declined.
    if order['state'] in ('HELD','CAPTURE_PENDING','CAPTURED'):
        return bool(order.get('booking_id') or order.get('bundle_id'))
    if order['state']=='RELEASE_PENDING':
        return bool(order.get('authorized_at') or order.get('booking_id') or order.get('bundle_id')
                    or order.get('last_error')=='UNEXPECTED_ONE_STAGE')
    if order['state']=='RELEASED':
        return True
    return order['state']=='FAILED' and order.get('last_error')=='BANK_DECLINED'


@app.get('/gpb/paymentReg.html',include_in_schema=False)
@app.get('/api/gpb/paymentReg.html',include_in_schema=False)
def gpb_register_payment(request:Request,db:Session=Depends(db_session)):
    kind='register-payment-response'
    gpb_trace_stage(request,'validate')
    if not GPB.enabled:return gpb_cpa_reply(request,kind,False,'disabled','Unavailable')
    args=gpb_callback_fields(request)
    if not args:
        gpb_audit_unbound(db,'RP','invalid_fields_or_auth')
        return gpb_cpa_reply(request,kind,False,'invalid_fields_or_auth','Invalid request')
    oid,token=args
    try:
        gpb_trace_stage(request,'db_order_lock')
        p=row(db,"SELECT * FROM dorm_booking.gpb_payment_orders WHERE id=:id AND bank_token=:token FOR UPDATE",id=oid,token=token)
        gpb_trace_order(request,p)
        if not p:
            gpb_audit_unbound(db,'RP','unknown_transaction')
            return gpb_cpa_reply(request,kind,False,'unknown_transaction','Unknown transaction')
        first=p.get('rp_first_received_at') is None
        if first:
            # The first valid RP is a wake-up signal, not payment proof.
            gpb_trace_stage(request,'rp_received_commit')
            db.execute(text("""UPDATE dorm_booking.gpb_payment_orders
              SET rp_first_received_at=clock_timestamp(),
                  next_attempt_at=CASE WHEN state='AWAITING' THEN clock_timestamp() ELSE next_attempt_at END
              WHERE id=:id"""),{'id':oid})
            # Make receipt durable even if bank or DB reconciliation times out.
            gpb_audit(db,{**p,'rp_first_received_at':True},'RP','INFO','received')
            db.commit()
            gpb_trace_stage(request,'rp_relock')
            p=row(db,"SELECT * FROM dorm_booking.gpb_payment_orders WHERE id=:id AND bank_token=:token FOR UPDATE",id=oid,token=token)
            if not p:return gpb_cpa_reply(request,kind,False,'unknown_transaction','Unknown transaction')
        # Reconcile on the first callback if still due, instead of sending a
        # premature error back to the bank and waiting for the worker. Repeated
        # callbacks respect the worker's backoff and row lock.
        if p['state']=='AWAITING' and p['next_attempt_at']<=scalar(db,'SELECT clock_timestamp()'):
            gpb_trace_stage(request,'rp_reconcile')
            gpb_process_due(db,p)
            p=row(db,"SELECT * FROM dorm_booking.gpb_payment_orders WHERE id=:id FOR UPDATE",id=oid)
        gpb_trace_order(request,p)
        gpb_trace_stage(request,'rp_ack')
        ok=gpb_can_acknowledge_registration(p)
        if ok:
            db.execute(text("""UPDATE dorm_booking.gpb_payment_orders
              SET rp_acknowledged_at=COALESCE(rp_acknowledged_at,clock_timestamp())
              WHERE id=:id"""),{'id':oid})
        gpb_audit(db,{**p,'rp_acknowledged_at':True if ok else p.get('rp_acknowledged_at')},'RP','SUCCESS' if ok else 'INFO','registered' if ok else 'awaiting_verified_result')
        gpb_trace_stage(request,'db_commit')
        db.commit()
        reason='registered' if ok else 'awaiting_verified_result'
        if not ok:
            error=p.get('last_error')
            # Only fixed codes from our own reconciliation, never raw data.
            if error in ('BANK_PENDING','BANK_IDENTITY_UNVERIFIED','BANK_UNAVAILABLE','BANK_SESSION_UNAVAILABLE',
                         'BOOKING_TEMPORARILY_UNAVAILABLE','APP_RECONCILIATION_ERROR','DB_UNKNOWN') or (
                         isinstance(error,str) and re.fullmatch(r'(DB_[A-Z0-9]{5}|APP_HTTP_[0-9]{3}|BANK_HTTP_[0-9]{3})',error)):
                reason=reason+':'+error
        return gpb_cpa_reply(request,kind,ok,reason,'OK' if ok else 'Checking transaction')
    except (SQLAlchemyError,HTTPException,ValueError) as exc:
        gpb_trace_failure(request,exc)
        gpb_trace_stage(request,'rollback')
        db.rollback()
        gpb_note_fault('RP',gpb_db_code(exc))
        return gpb_cpa_reply(request,kind,False,gpb_db_code(exc),'Temporary unavailable')


def gpb_audit(db,p,stage,result,code,*,actor_id=None):
    """Best-effort persistent diagnostics; no secrets, raw XML, PAN or bank token."""
    try:
        # Only server-generated stage/result codes; no raw exception text.
        code=code if isinstance(code,str) and re.fullmatch(r'[A-Za-z0-9_:]{1,100}',code) else 'UNKNOWN'
        stage=stage if stage in ('START','CPA','RP','STATE','RETRY','ARRIVAL_CAPTURE','ADMIN_REFUND') else 'STATE'
        p=p or {}
        oid=p.get('id')
        identity=p.get('identity_key','')
        login=identity.rsplit(':',1)[-1] if identity.startswith('student:') else None
        error=p.get('last_error')
        error=error if isinstance(error,str) and re.fullmatch(r'[A-Za-z0-9_:]{1,100}',error) else None
        details={'order_id':oid,'reason':code,'stage':stage,'state':p.get('state'),
                 'last_error':error,'bank_token_bound':bool(p.get('bank_token')),
                 'rp_received':bool(p.get('rp_first_received_at')),
                 'rp_acknowledged':bool(p.get('rp_acknowledged_at')),
                 'next_attempt_at':str(p['next_attempt_at']) if p.get('next_attempt_at') else None,
                 'attempts':p.get('attempts'),'draft_kind':p.get('draft_kind'),
                 'host_organization_id':p.get('host_organization_id'),'student_login':login,
                 'booking_id':p.get('booking_id'),'bundle_id':p.get('bundle_id')}
        explanations={'ORDER_CREATED':'Заказ создан, ожидается CPA банка',
            'accepted':'CPA: обработчик сформировал положительный ответ',
            'already_bound':'CPA: повторный запрос для уже связанной операции',
            'order_expired':'Истёк срок оформления заказа',
            'active_booking':'У пользователя уже имеется действующая бронь',
            'arrival_passed':'Время прибытия уже прошло',
            'arrival_taken':'Время прибытия уже занято',
            'bundle_unavailable':'Места или участники общей заявки недоступны',
            'bundle_consent_missing':'Нет согласия участников общей заявки',
            'user_unavailable':'Пользователь неактивен или не найден',
            'price_or_provider_changed':'Изменилась сумма или организация размещения',
            'token_mismatch':'Несовпадение идентификатора операции',
            'order_not_awaiting':'Заказ уже не ожидает оплаты',
            'received':'RP: уведомление получено, результат ещё проверяется',
            'invalid_fields_or_auth':'Входящий запрос содержит неверные параметры или не прошёл авторизацию',
            'order_not_found':'Заказ для CPA не найден',
            'unknown_transaction':'Не найдена связь заказа и операции банка',
            'bed_unavailable':'Место недоступно на выбранные даты',
            'tariff_unavailable':'Нет подходящего тарифа',
            'bundle_tariff_unavailable':'Нет общего тарифа или периода для выбранных мест',
            'gender_mismatch':'Не выполнено условие совместного размещения',
            'registered':'RP: подтверждена регистрация операции в системе',
            'awaiting_verified_result':'RP: результат банка ещё не подтверждён системой',
            'CAPTURE_QUEUED':'Заселение: назначено завершение оплаты',
            'REFUND_QUEUED':'Администратор подтвердил отмену и возврат',
            'FAILED:CHECKOUT_EXPIRED':'Срок оформления завершён без привязанной операции банка',
            'FAILED:BANK_DECLINED':'Банк не подтвердил оплату',
            'BANK_RESULT:AUTHENTICATION_FAILED':'Банк сообщил об ошибке аутентификации карты',
            'BANK_RESULT:CPA_FAILED':'Банк сообщил об ошибке взаимодействия с магазином',
            'HELD':'Заморозка подтверждена, заявка сохранена',
            'CAPTURE_PENDING':'Ожидается завершение оплаты',
            'CAPTURED':'Списание подтверждено банком',
            'RELEASE_PENDING':'Ожидается отмена платежа или возврат',
            'RELEASED':'Отмена платежа или возврат подтверждены банком'}
        message='GPB '+stage+': '+code+' · '+explanations.get(code,'Проверить код операции')+(' · '+error if error and code!=error else '')+(' · '+oid if oid else '')+(' · '+login if login else '')
        event='GPB_'+stage
        # Avoid exhausting logs during repeated RP/worker retries; successful
        # transitions are separately recorded, even if they occur close together.
        with db.begin_nested():
            db.execute(text("""INSERT INTO dorm_booking.activity_logs
                (organization_id,actor_user_id,event_type,entity_type,entity_id,result,message,details)
                SELECT :org,:actor,:event,'gpb_payment_orders',NULL,:result,:message,CAST(:details AS jsonb)
                WHERE NOT EXISTS (SELECT 1 FROM dorm_booking.activity_logs l
                  WHERE l.event_type=:event AND l.created_at>clock_timestamp()-interval '30 minutes'
                    AND l.message=:message)"""),
                {'org':p.get('host_organization_id') or p.get('organization_id'),'actor':actor_id,
                 'event':event,'result':result,'message':message,'details':json.dumps(details,ensure_ascii=False)})
    except Exception:
        # A logging problem must not roll back a payment or delay its bank response.
        return


_gpb_unbound_audit_times={}
_gpb_unbound_audit_lock=Lock()

def gpb_audit_unbound(db, stage, reason):
    # No trusted order context: aggregate by fixed reason only, at most once in
    # thirty minutes per process; never persist supplied IDs or query parameters.
    if stage not in ('CPA','RP'):return
    if reason not in ('invalid_fields_or_auth','order_not_found','unknown_transaction'):
        reason='callback_unavailable'
    key=(stage,reason)
    with _gpb_unbound_audit_lock:
        now=perf_counter()
        if now-_gpb_unbound_audit_times.get(key,-1801)<1800:return
        _gpb_unbound_audit_times[key]=now
    try:
        db.rollback()
        gpb_audit(db,None,stage,'ERROR',reason)
        db.commit()
    except Exception:
        db.rollback()


def gpb_update(db,p,state,error=None,**values):
    # Only the fixed transition fields below may be changed; no dynamic client input.
    allowed={'authorized_at','capture_due_at','booking_id','bundle_id'}
    if set(values)-allowed:raise ValueError('Invalid payment transition')
    fields=', '.join(f'{name}=:{name}' for name in values)
    # The state is a server-side enum value. Use a fixed expression chosen in
    # Python rather than reusing a bound state parameter in an unrelated CASE.
    schedule='CAST(:capture_due_at AS timestamptz)' if state=='HELD' else 'clock_timestamp()'
    if state=='HELD' and values.get('capture_due_at') is None:
        schedule='capture_due_at'
    db.execute(text("UPDATE dorm_booking.gpb_payment_orders SET state=:state,last_error=:error,updated_at=clock_timestamp(),"
                    "next_attempt_at="+schedule+(', '+fields if fields else '')+" WHERE id=:id"),
               {'state':state,'error':error,'id':p['id'],**values})
    gpb_audit(db,{**p,**values,'state':state},'STATE','ERROR' if state in ('FAILED','REVIEW') else 'INFO',state+(':'+error if error else ''))


def gpb_sqlstate(exc):
    # SQLAlchemy may wrap a DBAPI error or be chained behind an HTTPException.
    # Never inspect/emit str(exc), SQL, bind values, card data or bank responses.
    seen=set()
    pending=[exc]
    while pending:
        item=pending.pop()
        if item is None or id(item) in seen:continue
        seen.add(id(item))
        state=getattr(item,'sqlstate',None) or getattr(item,'pgcode',None)
        if isinstance(state,str) and len(state)==5 and state.isalnum() and state.isascii():
            return state.upper()
        pending.extend((getattr(item,'__context__',None),getattr(item,'__cause__',None),getattr(item,'orig',None)))
    return None


def gpb_is_business_db_error(exc):
    state=gpb_sqlstate(exc)
    # SQL user exceptions and integrity conflicts can describe failed eligibility.
    # Unknown syntax, missing schema, connection and transaction faults cannot.
    return bool(state and (state.startswith('23') or state=='P0001'))


def gpb_db_code(exc):
    state=gpb_sqlstate(exc)
    if state:return 'DB_'+state
    if isinstance(exc,SQLAlchemyError):return 'DB_UNKNOWN'
    if isinstance(exc,HTTPException):return 'APP_HTTP_'+str(exc.status_code)
    return 'APP_RECONCILIATION_ERROR'


# One warning per diagnostic code per process, reset only on restart.
# No order IDs or personal data. Finite SQLSTATE namespace, no raw exceptions.
_gpb_reported_faults=set()
def gpb_note_fault(stage,code):
    key=(stage,code)
    if key not in _gpb_reported_faults:
        _gpb_reported_faults.add(key)
        logger.warning('GPB reconciliation suspended temporarily: stage=%s; code=%s',stage,code)


def gpb_retry(db,p,code='BANK_PENDING'):
    # Persist the delay atomically. For a local DB failure, avoid repeatedly
    # querying the bank while the same SQL/schema failure remains unresolved.
    local_error=(code.startswith(('DB_','APP_')) or code=='BOOKING_TEMPORARILY_UNAVAILABLE')
    if local_error:gpb_note_fault('ORDER',code)
    delay=900 if local_error else min(300,5+15*max(0,int(p.get('attempts',0))))
    # A valid RP normally arrives when the bank is about to publish the
    # authoritative result. Do not inherit a long card-entry backoff here.
    # Limit this faster read-only window to the first two minutes after RP;
    # network/identity/local DB failures and capture/reversal keep old backoff.
    schedule="CAST(:delay AS integer)"
    if code=='BANK_PENDING' and p.get('state')=='AWAITING' and p.get('bank_token') and p.get('rp_first_received_at'):
        schedule="CASE WHEN rp_first_received_at >= clock_timestamp()-interval '120 seconds' THEN LEAST(CAST(:delay AS integer),15) ELSE CAST(:delay AS integer) END"
    db.execute(text("UPDATE dorm_booking.gpb_payment_orders SET attempts=attempts+1,"
        "next_attempt_at=clock_timestamp()+("+schedule+")*interval '1 second',"
        "last_error=:code,updated_at=clock_timestamp() WHERE id=:id"),
        {'code':code,'id':p['id'],'delay':delay})
    if p.get('last_error')!=code or int(p.get('attempts',0))%12==0:
        gpb_audit(db,p,'RETRY','INFO' if code in ('BANK_PENDING','CAPTURE_CONFIRMATION_PENDING','RELEASE_CONFIRMATION_PENDING') else 'ERROR',code)


def gpb_process_due(db,p):
    # Keep the row lock outside the savepoint. If local reconciliation throws,
    # roll back only its work and persist a 15-minute retry before committing.
    # Never retry a capture/reversal POST without checking bank history first.
    try:
        with db.begin_nested():
            gpb_reconcile_order(db,p)
    except SQLAlchemyError as exc:
        gpb_retry(db,p,gpb_db_code(exc))
    except (HTTPException,ValueError,TypeError,KeyError) as exc:
        gpb_retry(db,p,gpb_db_code(exc))


def gpb_authorization_time(details,now):
    try:
        value=datetime.fromtimestamp(int(details['finishedAt'])/1000,tz=timezone.utc)
        if abs((now-value).total_seconds())<86400*7 and value<=now+timedelta(minutes=2):return min(now,value)
    except (ValueError,TypeError,KeyError,OverflowError,OSError):pass
    return now


def gpb_reconcile_order(db,p):
    # The caller locks this order with FOR UPDATE SKIP LOCKED. All writes, including
    # the link to the booking and its outbox event, are committed atomically.
    now=scalar(db,'SELECT clock_timestamp()')
    state=p['state']
    if state=='HELD':
        # Durable capture claim BEFORE any external capture request.
        if p['capture_due_at']<=now:gpb_update(db,p,'CAPTURE_PENDING')
        return
    if not p['bank_token']:
        if p['expires_at']<=now:gpb_update(db,p,'FAILED','CHECKOUT_EXPIRED')
        else:gpb_retry(db,p)
        return
    try: details=GPB.history(p['bank_token'])
    except BankError as exc:gpb_retry(db,p,str(exc)[:80]);return
    if not GPB.matching(details,p):
        # A forged callback or unrelated transaction can never authorize a booking.
        gpb_retry(db,p,'BANK_IDENTITY_UNVERIFIED');return
    outcome=bank_outcome(details)
    if state in ('AWAITING','CAPTURE_PENDING','RELEASE_PENDING') and partial_release_detected(details,p['amount_minor']):
        gpb_update(db,p,'REVIEW','PARTIAL_REFUND_NEEDS_RECONCILIATION');return
    if state in ('AWAITING','RELEASE_PENDING') and (full_release_confirmed(details,p['amount_minor']) or outcome=='RELEASED'):
        gpb_update(db,p,'RELEASED','BANK_ALREADY_REVERSED');return
    if outcome in ('HELD','CAPTURED') and not GPB.matching_amount(details,p):
        gpb_note_fault('ORDER','AMOUNT_OR_CURRENCY_MISMATCH')
        gpb_update(db,p,'REVIEW','AMOUNT_OR_CURRENCY_MISMATCH');return
    if state=='AWAITING':
        if outcome=='FAILED':
            reason=details.get('extendedCode')
            safe=reason if reason in ('CPA_FAILED','AUTHENTICATION_FAILED','DECLINED','INSUFFICIENT_FUNDS') else 'BANK_DECLINED'
            gpb_audit(db,p,'STATE','ERROR','BANK_RESULT:'+safe)
            gpb_update(db,p,'FAILED','BANK_DECLINED');return
        if outcome=='RELEASED' or full_release_confirmed(details,p['amount_minor']):
            gpb_update(db,p,'RELEASED','BANK_ALREADY_REVERSED');return
        if outcome=='CAPTURED':
            # Unexpected one-stage debit: never treat it as a valid hold. Compensate
            # using the bank's refund endpoint, not normal capture or a booking.
            gpb_update(db,p,'RELEASE_PENDING','UNEXPECTED_ONE_STAGE');return
        if outcome!='HELD':
            gpb_retry(db,p);return
        at=gpb_authorization_time(details,now)
        # The checkout expiry bounds when the bank may authorize the payment,
        # not when our worker may observe that already-authorized payment.
        # If reconciliation itself missed the whole cancellation period, do not
        # silently create a booking and immediately debit the user.
        if at>p['expires_at'] or at+timedelta(seconds=p['cancellation_seconds'])<=now:
            gpb_update(db,p,'RELEASE_PENDING','CHECKOUT_EXPIRED_AFTER_HOLD',authorized_at=at);return
        user=gpb_user(db,p)
        if not user or gpb_identity(user)!=p['identity_key']:
            gpb_update(db,p,'RELEASE_PENDING','OWNER_UNAVAILABLE',authorized_at=at);return
        try:
            with db.begin_nested():
                if p.get('checkout_beds') or p.get('checkout_quota'):
                    db.execute(text("SELECT set_config('dorm_booking.gpb_checkout_order',:id,true)"),{'id':p['id']})
                target=gpb_create_target(db,user,p['draft_kind'],p['draft'],p['amount_minor'],p['host_organization_id'],commit=False)
                if p.get('checkout_beds'):
                    actual=rows(db,"""SELECT bp.bed_id,bp.check_in_date::text AS check_in,bp.check_out_date::text AS check_out
                        FROM dorm_booking.bookings bk JOIN dorm_booking.bed_periods bp ON bp.id=bk.bed_period_id
                        WHERE bk.id=:bid OR bk.bundle_id=:bundle ORDER BY bp.bed_id""",
                        bid=target.get('booking_id'),bundle=target.get('bundle_id'))
                    if actual!=sorted(p['checkout_beds'],key=lambda x:x['bed_id']):
                        fail('Период или места изменились. Требуется новая оплата.',409)
                if p.get('checkout_quota'):
                    actual_quota=row(db,"""SELECT s.pool_id,s.id AS slot_id,qp.check_in_date::text AS check_in,
                        qp.check_out_date::text AS check_out
                        FROM dorm_booking.bookings bk
                        JOIN dorm_booking.quota_slot_periods qp ON qp.id=bk.quota_slot_period_id
                        JOIN dorm_booking.quota_slots s ON s.id=qp.slot_id WHERE bk.id=:bid""",
                        bid=target.get('booking_id'))
                    expected_quota={k:p['checkout_quota'][k] for k in ('pool_id','slot_id','check_in','check_out')}
                    if actual_quota!=expected_quota:
                        fail('Период или место в пуле изменились. Требуется новая оплата.',409)
                gpb_update(db,p,'HELD',authorized_at=at,capture_due_at=at+timedelta(seconds=p['cancellation_seconds']),**target)
        except HTTPException as exc:
            sqlstate=gpb_sqlstate(exc)
            if exc.status_code>=500 or (sqlstate and not gpb_is_business_db_error(exc)):
                gpb_retry(db,p,gpb_db_code(exc))
            else:gpb_update(db,p,'RELEASE_PENDING','BOOKING_UNAVAILABLE',authorized_at=at)
        except SQLAlchemyError as exc:
            gpb_retry(db,p,gpb_db_code(exc))
        return
    if state=='CAPTURE_PENDING':
        if outcome=='CAPTURED':
            if full_release_confirmed(details,p['amount_minor']):gpb_update(db,p,'REVIEW','BANK_ALREADY_REVERSED')
            else:gpb_update(db,p,'CAPTURED')
            return
        if outcome!='HELD':
            if outcome in ('FAILED','RELEASED'):gpb_update(db,p,'REVIEW','HOLD_NOT_AVAILABLE')
            else:gpb_retry(db,p)
            return
        try:
            # Same transaction token; always read authoritative state before
            # retrying completion if a previous request timed out.
            result=GPB.capture(p['bank_token'],p['amount_minor'])
            if bank_outcome(result)=='CAPTURED' and GPB.matching(result,p) and GPB.matching_amount(result,p):
                gpb_update(db,p,'CAPTURED')
            else:gpb_retry(db,p,'CAPTURE_CONFIRMATION_PENDING')
        except BankError as exc:gpb_retry(db,p,str(exc)[:80])
        return
    if state=='RELEASE_PENDING':
        if full_release_confirmed(details,p['amount_minor']) or outcome=='RELEASED':
            gpb_update(db,p,'RELEASED');return
        if outcome not in ('HELD','CAPTURED'):
            # A timeout alone is not proof that the bank lifted authorization.
            if outcome=='FAILED':gpb_update(db,p,'REVIEW','RELEASE_NEEDS_RECONCILIATION')
            else:gpb_retry(db,p)
            return
        try:
            result=GPB.release(p['bank_token'],p['amount_minor'],p['id'])
            if result.get('status')=='SUCCESS' and result.get('action') in ('REVERSAL','REFUND'):
                gpb_update(db,p,'RELEASED')
            else:gpb_retry(db,p,'RELEASE_CONFIRMATION_PENDING')
        except BankError as exc:gpb_retry(db,p,str(exc)[:80])


class GPBCallbackAccessFilter(logging.Filter):
    def filter(self,record):
        args=record.args
        if isinstance(args,tuple) and len(args)>=3 and isinstance(args[2],str):
            path=args[2].split('?',1)[0]
            if path.lower().startswith(('/gpb/','/api/gpb/')):
                # Remove both query and arbitrary path segments from logs.
                canonical=next((p for p in _GPB_CALLBACK_PATHS if p.lower()==path.rstrip('/').lower()),None)
                record.args=(*args[:2],canonical or '/gpb/[unrecognized-path]',*args[3:])
            elif path=='/api/platform/gpb/diagnostics':
                record.args=(*args[:2],path,*args[3:])
        return True


app.add_middleware(GPBCallbackTraceMiddleware)

_gpb_worker_stop=None
@app.on_event('startup')
def start_gpb_payment_worker():
    import threading
    global _gpb_worker_stop
    logging.getLogger('uvicorn.access').addFilter(GPBCallbackAccessFilter())
    gpb_callback_diagnostics.start(gpb_write_callback_events)
    if not GPB.enabled:return
    _gpb_worker_stop=threading.Event()
    stop=_gpb_worker_stop
    def loop():
        global engine
        delay=5
        while not stop.wait(delay):
            try:
                if engine is None:engine=create_engine(DATABASE_URL,pool_pre_ping=True,future=True)
                # Multiple app instances are safe: the row lock serializes each
                # operation, and a claimed capture survives process termination.
                for _ in range(10):
                    if stop.is_set():break
                    with Session(engine) as db:
                        p=row(db,"""SELECT * FROM dorm_booking.gpb_payment_orders
                          WHERE state IN ('AWAITING','HELD','CAPTURE_PENDING','RELEASE_PENDING')
                          AND next_attempt_at<=clock_timestamp() ORDER BY next_attempt_at,id
                          LIMIT 1 FOR UPDATE SKIP LOCKED""")
                        if not p:break
                        gpb_process_due(db,p);db.commit()
                delay=5
            except Exception as exc:
                # Even if the DB is too broken to persist a per-order retry,
                # back off the WHOLE worker; no 5-second error/bank request loop.
                delay=min(900,max(60,delay*2))
                gpb_note_fault('WORKER',gpb_db_code(exc))
    threading.Thread(target=loop,name='gpb-payment-worker',daemon=True).start()

@app.on_event('shutdown')
def stop_gpb_payment_worker():
    gpb_callback_diagnostics.stop()
    if _gpb_worker_stop is not None:_gpb_worker_stop.set()


@app.get('/api/admin/payments/gpb')
def gpb_admin_payments(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u);gpb_require_enabled()
    return rows(db,"""SELECT id,booking_id,bundle_id,organization_id,host_organization_id,amount_minor,state,last_error,created_at,authorized_at,capture_due_at,updated_at
        FROM dorm_booking.gpb_payment_orders
        WHERE (organization_id=:org OR host_organization_id=:org)
          AND NOT (state='FAILED' AND COALESCE(last_error,'') IN ('START_REJECTED','START_UNAVAILABLE')
            AND bank_token IS NULL AND booking_id IS NULL AND bundle_id IS NULL
            AND authorized_at IS NULL AND capture_due_at IS NULL
            AND rp_first_received_at IS NULL AND rp_acknowledged_at IS NULL
            AND draft->>'checkout_request_id' IS NOT NULL)
        ORDER BY created_at DESC LIMIT 200""",org=oid)


class NewBlock(BaseModel):
    building_id: int
    floor_id: int
    name: str = Field(min_length=1,max_length=150)
    gender_policy: str='ANY'


@app.post('/api/admin/blocks')
def add_block(body: NewBlock,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    return _add_block(body,db,u)


def _add_block(body:NewBlock,db:Session,u:dict,*,commit=True):
    oid=org_admin(u)
    building = row(db, """SELECT b.building_layout FROM dorm_booking.buildings b
          JOIN dorm_booking.floors f ON f.building_id=b.id AND f.organization_id=b.organization_id
          WHERE b.id=:b AND f.id=:f AND b.organization_id=:o""",
          b=body.building_id,f=body.floor_id,o=oid)
    if not building:
        fail('Выбранный этаж не относится к общежитию',404)
    if building['building_layout']=='CORRIDOR':
        fail('В коридорной планировке блоки не предусмотрены',409)
    if body.gender_policy not in ('ANY','MALE','FEMALE'):
        fail('Недопустимое правило размещения по полу',422)
    try:
        # An empty block starts inactive; it can be activated after rooms are created.
        bid=scalar(db,"""INSERT INTO dorm_booking.blocks(organization_id,building_id,floor_id,name,gender_policy,status)
           VALUES(:o,:b,:f,:name,:gender,'INACTIVE') RETURNING id""",
           o=oid,b=body.building_id,f=body.floor_id,name=body.name.strip(),gender=body.gender_policy)
        code = f'SYS_BLOCK_{bid}'
        if scalar(db,'SELECT 1 FROM dorm_booking.blocks WHERE building_id=:building AND code=:code',
                  building=body.building_id,code=code):
            code='SYS_BLOCK_'+secrets.token_hex(10).upper()
        db.execute(text('UPDATE dorm_booking.blocks SET code=:code WHERE id=:id'),{'code':code,'id':bid})
        log(db,u,'BLOCK_CREATED','blocks',bid)
        if commit: db.commit()
        return {'id':bid}
    except SQLAlchemyError as e:
        db.rollback()
        raise wrap_db_error(e)


class BookingRulesSettings(BaseModel):
    start_min_days: int = Field(ge=0, le=7)
    start_max_days: int = Field(ge=0, le=7)
    paid_max_months: int = Field(ge=1, le=120)
    guest_max_days: int = Field(ge=1, le=365)
    budget_requires_study_end: bool = False
    require_student_dormitory_assignment: Optional[bool] = None
    booking_offset_enabled: Optional[bool] = None
    booking_offset_percent: Optional[Decimal] = Field(default=None,ge=0,le=100,max_digits=5,decimal_places=2)
    cancellation_hours: Optional[Decimal] = Field(default=None,ge=MIN_CANCELLATION_HOURS,le=MAX_CANCELLATION_HOURS,max_digits=5,decimal_places=2)
    arrival_schedule_enabled: Optional[bool] = None
    arrival_schedule: Optional[dict] = None
    arrival_slot_minutes: Optional[int] = Field(default=None,ge=1,le=180)


@app.get('/api/admin/booking-rules')
def admin_booking_rules(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    value=row(db, """SELECT start_min_days,start_max_days,paid_max_months,
        guest_max_days,budget_requires_study_end,require_student_dormitory_assignment,booking_offset_enabled,booking_offset_percent,cancellation_hours,arrival_schedule_enabled,arrival_schedule,arrival_slot_minutes FROM dorm_booking.booking_rules
        WHERE organization_id=:org""",org=oid)
    return {'configured':value is not None,'max_cancellation_hours':MAX_CANCELLATION_HOURS,
            **(value or dict(start_min_days=1,start_max_days=7,paid_max_months=12,
                              guest_max_days=7,budget_requires_study_end=False,require_student_dormitory_assignment=False,booking_offset_enabled=False,booking_offset_percent=0,cancellation_hours=DEFAULT_CANCELLATION_HOURS,arrival_schedule_enabled=False,arrival_schedule=DEFAULT_ARRIVAL_SCHEDULE,arrival_slot_minutes=30))}


@app.put('/api/admin/booking-rules')
def admin_update_booking_rules(body:BookingRulesSettings,
                               db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    existing_schedule=row(db,"SELECT arrival_schedule_enabled,arrival_schedule,arrival_slot_minutes FROM dorm_booking.booking_rules WHERE organization_id=:org",org=oid) or {}
    schedule_enabled=body.arrival_schedule_enabled if body.arrival_schedule_enabled is not None else bool(existing_schedule.get('arrival_schedule_enabled'))
    schedule=body.arrival_schedule if body.arrival_schedule is not None else existing_schedule.get('arrival_schedule',DEFAULT_ARRIVAL_SCHEDULE)
    minutes=body.arrival_slot_minutes if body.arrival_slot_minutes is not None else existing_schedule.get('arrival_slot_minutes',30)
    try:
        schedule=validate_arrival_schedule(schedule,minutes)
    except ValueError as exc:
        fail(str(exc),422)
    if body.start_max_days<body.start_min_days:
        fail('Последний день начала проживания не может быть раньше первого',422)
    if body.budget_requires_study_end:
        missing = scalar(db, """SELECT count(*) FROM dorm_booking.users
            WHERE organization_id=:org AND role='STUDENT'
              AND education_basis='BUDGET' AND study_end_date IS NULL""", org=oid) or 0
        if missing:
            fail(f'Нельзя включить обязательную дату окончания обучения: у {missing} '
                 f'бюджетных студентов она не заполнена. Сначала заполните эти даты '
                 f'или оставьте настройку выключенной.', 409)
    require_placement = (body.require_student_dormitory_assignment if body.require_student_dormitory_assignment is not None
                        else student_dormitory_assignment_required(db, oid))
    if require_placement:
        missing_buildings = scalar(db, """SELECT count(*) FROM dorm_booking.buildings
            WHERE organization_id=:org AND status='ACTIVE' AND settlement_category IS NULL""", org=oid) or 0
        if missing_buildings:
            fail(f'Нельзя включить ограничение поселения: у {missing_buildings} активных общежитий не указана категория заселения. Сначала заполните её в карточках общежитий.', 409)
    if body.booking_offset_enabled is True and body.booking_offset_percent is None:
        fail('Укажите процент взаимозачёта',422)
    if body.booking_offset_enabled is True and not scalar(db,"SELECT 1 FROM dorm_booking.organizations WHERE id=:org AND organization_type='UNIVERSITY'",org=oid):
        fail('Взаимозачёт доступен только для ВУЗов',422)
    try:
        db.execute(text("""INSERT INTO dorm_booking.booking_rules
          (organization_id,start_min_days,start_max_days,paid_max_months,
           guest_max_days,budget_requires_study_end,require_student_dormitory_assignment,booking_offset_enabled,booking_offset_percent,cancellation_hours,arrival_schedule_enabled,arrival_schedule,arrival_slot_minutes)
          VALUES(:org,:min,:max,:months,:days,:study,:placement,COALESCE(:offset_enabled,false),COALESCE(:offset_percent,0),COALESCE(:cancel_hours,24),:schedule_enabled,CAST(:schedule AS jsonb),:minutes)
          ON CONFLICT (organization_id) DO UPDATE SET
          start_min_days=EXCLUDED.start_min_days,
          start_max_days=EXCLUDED.start_max_days,
          paid_max_months=EXCLUDED.paid_max_months,
          guest_max_days=EXCLUDED.guest_max_days,
          budget_requires_study_end=EXCLUDED.budget_requires_study_end,
          require_student_dormitory_assignment=EXCLUDED.require_student_dormitory_assignment,
          booking_offset_enabled=COALESCE(:offset_enabled,booking_rules.booking_offset_enabled),
          booking_offset_percent=COALESCE(:offset_percent,booking_rules.booking_offset_percent),
          cancellation_hours=COALESCE(:cancel_hours,booking_rules.cancellation_hours),
          arrival_schedule_enabled=EXCLUDED.arrival_schedule_enabled,arrival_schedule=EXCLUDED.arrival_schedule,
          arrival_slot_minutes=EXCLUDED.arrival_slot_minutes"""),
          {'org':oid,'min':body.start_min_days,'max':body.start_max_days,
           'months':body.paid_max_months,'days':body.guest_max_days,
           'study':body.budget_requires_study_end,'placement':require_placement,'offset_enabled':body.booking_offset_enabled,'offset_percent':body.booking_offset_percent,'cancel_hours':body.cancellation_hours,'schedule_enabled':schedule_enabled,'schedule':json.dumps(schedule),'minutes':minutes})
        log(db,u,'BOOKING_RULES_UPDATED','booking_rules',oid)
        db.commit()
        return {'ok':True}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


@app.get('/api/admin/organization')
def admin_organization(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    return row(db,'SELECT id,short_name,name,organization_type,city,status,description,inn,kpp,ogrn,contact_phone,contact_email,website_url,brand_logo_url,brand_primary_color,brand_accent_color,brand_background_color,brand_font FROM dorm_booking.organizations WHERE id=:id',id=oid)


class OrgUpdate(BaseModel):
    brand_primary_color: str = '#941e2b'
    brand_accent_color: str = '#fbeef0'
    brand_background_color: str = '#f6f7fb'
    brand_font: str = 'Inter'
    short_name: str = Field(min_length=1, max_length=255)
    name: str = Field(min_length=2, max_length=255)
    description: Optional[str]=None
    city: Optional[str] = Field(default=None, max_length=120)
    status: str='ACTIVE'
    inn: Optional[str] = None
    kpp: Optional[str] = None
    ogrn: Optional[str] = None
    contact_phone: Optional[str] = None
    contact_email: Optional[str] = None
    website_url: Optional[str] = None


@app.put('/api/admin/organization')
def update_organization(body:OrgUpdate,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    if body.status not in ('ACTIVE','INACTIVE'):
        fail('Допускаются статусы ACTIVE или INACTIVE')
    fields = clean_org_requisites(body)
    ensure_unique_organization_inn(db, fields['inn'], oid)
    if not re.fullmatch(r'#[0-9a-fA-F]{6}', body.brand_primary_color):
        fail('Основной цвет должен быть в формате #RRGGBB', 422)
    if not re.fullmatch(r'#[0-9a-fA-F]{6}', body.brand_accent_color):
        fail('Дополнительный цвет должен быть в формате #RRGGBB', 422)
    if not re.fullmatch(r'#[0-9a-fA-F]{6}', body.brand_background_color):
        fail('Цвет фона должен быть в формате #RRGGBB', 422)
    if body.brand_font not in ('Inter', 'Arial', 'Georgia', 'Verdana', 'Tahoma'):
        fail('Недоступный шрифт', 422)
    try:
        db.execute(text("""UPDATE dorm_booking.organizations SET name=:name,short_name=:short,
                 description=:desc,city=:city,status=:status,inn=:inn,kpp=:kpp,ogrn=:ogrn,
                 contact_phone=:contact_phone,contact_email=:contact_email,website_url=:website_url,
                 brand_primary_color=:primary_color,brand_accent_color=:accent_color,
                 brand_background_color=:background_color,brand_font=:brand_font
                 WHERE id=:id"""),
                 dict(name=body.name.strip(),short=body.short_name.strip(),desc=body.description,
                      city=(body.city or '').strip() or None,status=body.status,id=oid,
                      primary_color=body.brand_primary_color,accent_color=body.brand_accent_color,
                      background_color=body.brand_background_color,brand_font=body.brand_font,**fields))
    except SQLAlchemyError as e:
        db.rollback()
        raise wrap_db_error(e)
    log(db,u,'ORGANIZATION_UPDATED','organizations',oid)
    db.commit()
    return {'ok':True}


class FeeTierIn(BaseModel):
    from_amount: float=Field(ge=0)
    to_amount: Optional[float]=None
    multiplier: float=Field(ge=0,le=1)


@app.get('/api/admin/fee-tiers')
def admin_fee_tiers(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    return rows(db,"""SELECT t.* FROM dorm_booking.booking_fee_tiers t
      JOIN dorm_booking.booking_fee_policies p ON p.id=t.policy_id WHERE p.organization_id=:o AND p.occupant_category='ANY' AND p.citizenship_category='ANY'
      ORDER BY t.from_amount""",o=oid)


@app.post('/api/admin/fee-tiers')
def create_fee_tier(body:FeeTierIn,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    pid=scalar(db,"SELECT id FROM dorm_booking.booking_fee_policies WHERE organization_id=:org AND occupant_category='ANY' AND citizenship_category='ANY'",org=oid)
    if pid is None:
        fail('Сначала создайте политику стоимости')
    try:
        tid=scalar(db,"""INSERT INTO dorm_booking.booking_fee_tiers(policy_id,from_amount,to_amount,multiplier)
          VALUES(:p,:lo,:hi,:k) RETURNING id""",p=pid,lo=body.from_amount,hi=body.to_amount,k=body.multiplier)
        log(db,u,'FEE_TIER_CREATED','booking_fee_tiers',tid)
        db.commit()
        return {'id':tid}
    except SQLAlchemyError as e:
        db.rollback()
        raise wrap_db_error(e)


@app.delete('/api/admin/fee-tiers/{tier_id}')
def delete_fee_tier(tier_id:int,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    existing=row(db,"""SELECT t.id FROM dorm_booking.booking_fee_tiers t
      JOIN dorm_booking.booking_fee_policies p ON p.id=t.policy_id
      WHERE t.id=:id AND p.organization_id=:org""",id=tier_id,org=oid)
    if not existing:
        fail('Диапазон не найден',404)
    try:
        db.execute(text('DELETE FROM dorm_booking.booking_fee_tiers WHERE id=:id'),{'id':tier_id})
        log(db,u,'FEE_TIER_DELETED','booking_fee_tiers',tier_id)
        db.commit()
        return {'ok':True}
    except SQLAlchemyError as e:
        db.rollback()
        raise wrap_db_error(e)


def media_location(relative_path: str) -> str:
    if relative_path.startswith(('/media/', s3_storage.S3_ROUTE, 'https://')):
        return relative_path
    return '/media/' + relative_path.lstrip('/')


@app.get('/api/media/s3/{key:path}')
def s3_photo_content(key:str,db:Session=Depends(db_session)):
    """Publicly readable *only* if the object is referenced in image metadata.

    S3 credentials stay server-side, and the bucket can stay private.
    """
    try:
        url=s3_storage.object_url(key)
    except ValueError:
        fail('Фотография не найдена',404)
    linked=scalar(db,"""SELECT 1 WHERE EXISTS (
         SELECT 1 FROM dorm_booking.media_files WHERE relative_path=:url
       ) OR EXISTS (
         SELECT 1 FROM dorm_booking.organizations WHERE brand_logo_url=:url
       )""",url=url)
    if not linked:
        fail('Фотография не найдена',404)
    try:
        payload=s3_storage.read(key)
    except Exception:
        import logging
        logging.getLogger('dorm_booking.s3').exception('S3 read failed')
        fail('Фотография временно недоступна в хранилище',503)
    return Response(content=payload,media_type='image/webp',
                    headers={'Cache-Control':'public, max-age=86400','X-Content-Type-Options':'nosniff'})


@app.get('/api/admin/media')
def admin_media_list(target_type: str, target_id: int, db: Session = Depends(db_session),
                     u: dict = Depends(current_user)):
    org_id = org_admin(u)
    targets = {'building':'building_id','room':'room_id','bed':'bed_id','category':'comfort_category_id'}
    column = targets.get(target_type)
    if not column:
        fail('Неверный тип объекта', 422)
    return [{**item, 'url': media_location(item['relative_path'])} for item in rows(db,
        f'''SELECT id,original_filename,relative_path,is_primary,sort_order FROM dorm_booking.media_files
            WHERE organization_id=:org AND {column}=:target ORDER BY is_primary DESC,sort_order,id''',
        org=org_id,target=target_id)]


@app.put('/api/admin/media/{media_id}/primary')
def admin_media_make_primary(media_id: int, db: Session = Depends(db_session),
                             u: dict = Depends(current_user)):
    org_id = org_admin(u)
    item = row(db, '''SELECT id,building_id,room_id,bed_id,comfort_category_id
                      FROM dorm_booking.media_files WHERE id=:id AND organization_id=:org''',
               id=media_id,org=org_id)
    if not item:
        fail('Фотография не найдена',404)
    column = next((field for field in ('building_id','room_id','bed_id','comfort_category_id') if item[field] is not None),None)
    try:
        db.execute(text(f'''UPDATE dorm_booking.media_files SET is_primary=FALSE
            WHERE organization_id=:org AND {column}=:target AND is_primary'''),
            {'org':org_id,'target':item[column]})
        db.execute(text('UPDATE dorm_booking.media_files SET is_primary=TRUE WHERE id=:id'),{'id':media_id})
        db.commit()
        return {'ok':True}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


@app.delete('/api/admin/media/{media_id}')
def admin_media_delete(media_id: int, db: Session = Depends(db_session),
                       u: dict = Depends(current_user)):
    org_id = org_admin(u)
    item = row(db, '''SELECT id,relative_path FROM dorm_booking.media_files
                      WHERE id=:id AND organization_id=:org''',id=media_id,org=org_id)
    if not item:
        fail('Фотография не найдена',404)
    try:
        db.execute(text('DELETE FROM dorm_booking.media_files WHERE id=:id'),{'id':media_id})
        log(db,u,'PHOTO_REMOVED','media_files',media_id)
        db.commit()
        relative = item['relative_path']
        key=s3_storage.object_key(relative)
        if key:
            try:
                s3_storage.delete(key)
            except Exception:
                import logging
                logging.getLogger('dorm_booking.s3').exception('S3 deletion failed; orphan may require cleanup')
                return {'ok':True,'warning':'Запись удалена, но S3-файл не удалился. Проверьте журнал сервера.'}
        elif relative.startswith('uploads/'):
            stored = (MEDIA_DIR / relative).resolve()
            if stored.is_relative_to((MEDIA_DIR/'uploads').resolve()):
                stored.unlink(missing_ok=True)
        return {'ok':True}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


@app.post('/api/admin/media')
async def upload_photo(request: Request, file:UploadFile=File(...), db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    form=await request.form()
    target_type=str(form.get('target_type') or 'building')
    target_id=int(form.get('target_id') or 0)
    column={'building':'building_id','room':'room_id','bed':'bed_id','category':'comfort_category_id'}.get(target_type)
    table={'building':'buildings','room':'rooms','bed':'beds','category':'comfort_categories'}.get(target_type)
    if not column or not target_id:
        fail('Неверный тип фотографии')
    if not row(db,f'SELECT id FROM dorm_booking.{table} WHERE id=:id AND organization_id=:o',id=target_id,o=oid):
        fail('Объект не найден',404)
    raw=await file.read(MAX_UPLOAD_BYTES+1)
    if len(raw)>MAX_UPLOAD_BYTES:
        fail('Размер фото не должен превышать установленный предел',413)
    from PIL import Image,UnidentifiedImageError
    try:
        picture=Image.open(io.BytesIO(raw))
        if picture.format not in ('JPEG','PNG','WEBP') or picture.width * picture.height > 20_000_000 or getattr(picture,'is_animated',False):
            fail('Допустимы обычные JPG, PNG или WEBP до 20 Мп',422)
        picture.verify()
        picture=Image.open(io.BytesIO(raw)).convert('RGB')
        picture.thumbnail((2200,1600))
    except (UnidentifiedImageError,ValueError,OSError,Image.DecompressionBombError):
        fail('Файл не является изображением')
    output=io.BytesIO()
    picture.save(output,'WEBP',quality=84)
    image_bytes=output.getvalue()
    stored_key=None
    path=None
    if s3_storage.configured_mode()=='s3':
        stored_key=f'organizations/{oid}/photos/{secrets.token_hex(16)}.webp'
        try:
            s3_storage.put(stored_key,image_bytes)
        except Exception:
            import logging
            logging.getLogger('dorm_booking.s3').exception('S3 photo upload failed')
            fail('Не удалось сохранить фотографию в S3',503)
        url=s3_storage.object_url(stored_key)
    else:
        uploads=MEDIA_DIR/'uploads'
        uploads.mkdir(parents=True,exist_ok=True)
        path=uploads/(secrets.token_hex(16)+'.webp')
        path.write_bytes(image_bytes)
        url='uploads/'+path.name
    try:
        mid=scalar(db,f"""INSERT INTO dorm_booking.media_files
          (organization_id,{column},original_filename,relative_path,mime_type,size_bytes,uploaded_by)
          VALUES(:o,:target,:original,:path,'image/webp',:size,:actor) RETURNING id""",
          o=oid,target=target_id,original=file.filename or 'photo',path=url,
          size=len(image_bytes),actor=u['id'])
        log(db,u,'PHOTO_UPLOADED','media_files',mid)
        db.commit()
        return {'id':mid,'url':media_location(url)}
    except SQLAlchemyError as e:
        db.rollback()
        if path:path.unlink(missing_ok=True)
        if stored_key:
            try:s3_storage.delete(stored_key)
            except Exception:
                import logging
                logging.getLogger('dorm_booking.s3').exception('S3 rollback cleanup failed')
        raise wrap_db_error(e)



@app.post('/api/admin/organization/logo')
async def admin_upload_brand_logo(file: UploadFile = File(...),
                                  db: Session = Depends(db_session),
                                  u: dict = Depends(current_user)):
    org_id = org_admin(u)
    raw = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        fail('Файл слишком большой', 413)
    from PIL import Image, UnidentifiedImageError
    try:
        image = Image.open(io.BytesIO(raw))
        image.verify()
        image = Image.open(io.BytesIO(raw)).convert('RGBA')
        image.thumbnail((700, 280))
    except (UnidentifiedImageError, ValueError, OSError):
        fail('Загрузите корректное изображение эмблемы', 422)
    output=io.BytesIO()
    image.save(output,'WEBP',quality=88)
    content=output.getvalue()
    path=None
    stored_key=None
    if s3_storage.configured_mode()=='s3':
        stored_key=f'organizations/{org_id}/logos/{secrets.token_hex(16)}.webp'
        try:
            s3_storage.put(stored_key,content)
        except Exception:
            import logging
            logging.getLogger('dorm_booking.s3').exception('S3 logo upload failed')
            fail('Не удалось сохранить эмблему в S3. Проверьте подключение.',503)
        url=s3_storage.object_url(stored_key)
    else:
        uploads=MEDIA_DIR/'uploads'
        uploads.mkdir(parents=True,exist_ok=True)
        path=uploads/(secrets.token_hex(16)+'.webp')
        path.write_bytes(content)
        url='/media/uploads/'+path.name
    try:
        db.execute(text("""UPDATE dorm_booking.organizations
            SET brand_logo_url=:logo WHERE id=:id"""),
            {'logo': url, 'id': org_id})
        log(db, u, 'ORGANIZATION_BRAND_LOGO_UPDATED', 'organizations', org_id)
        db.commit()
        return {'ok': True, 'brand_logo_url': url}
    except SQLAlchemyError as exc:
        db.rollback()
        if path:path.unlink(missing_ok=True)
        if stored_key:
            try:s3_storage.delete(stored_key)
            except Exception:
                import logging
                logging.getLogger('dorm_booking.s3').exception('S3 rollback logo cleanup failed')
        raise wrap_db_error(exc)



class BuildingEdit(BaseModel):
    name: str = Field(min_length=2, max_length=255)
    address: Optional[str] = None
    district: Optional[str] = None
    description: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    building_layout: Optional[str] = None
    building_type: str = 'DORMITORY'
    total_floors: Optional[int] = Field(default=None,ge=1)
    gender_policy: Optional[str] = None
    settlement_category: Optional[str] = None


@app.put('/api/admin/buildings/{building_id}')
def admin_update_building(building_id: int, body: BuildingEdit,
                          db: Session = Depends(db_session),
                          u: dict = Depends(current_user)):
    org_id = org_admin(u)
    if body.building_layout not in (None, 'CORRIDOR','BLOCK','APARTMENT','MIXED'):
        existing_layout = scalar(db, 'SELECT building_layout FROM dorm_booking.buildings WHERE id=:id AND organization_id=:org', id=building_id, org=org_id)
        if body.building_layout not in ('HOTEL','SECTION') or body.building_layout != existing_layout:
            fail('Выберите доступную планировку: коридорная, блочная, квартирная или смешанная', 422)
    if body.gender_policy not in (None, 'ANY','MALE','FEMALE'):
        fail('Недопустимое ограничение по полу', 422)
    if body.building_type not in ('DORMITORY','APARTMENT'):
        fail('Недопустимый тип общежития',422)
    existing_building = row(db, 'SELECT id, settlement_category FROM dorm_booking.buildings WHERE id=:id AND organization_id=:org FOR UPDATE',
                            id=building_id, org=org_id)
    if not existing_building:
        fail('Общежитие не найдено', 404)
    settlement_category = resolve_building_settlement_category(
        body.settlement_category, student_dormitory_assignment_required(db, org_id),
        existing=existing_building.get('settlement_category'))
    if body.building_layout=='CORRIDOR':
        existing_blocks=scalar(db,'''SELECT 1 FROM dorm_booking.blocks
            WHERE building_id=:building AND organization_id=:org LIMIT 1''',
            building=building_id,org=org_id)
        if existing_blocks:
            fail('Нельзя выбрать коридорную планировку, пока у общежития есть блоки',409)
    values = dict(id=building_id, org=org_id,
                  name=body.name.strip(),
                  address=(body.address or '').strip() or None,
                  district=(body.district or '').strip() or None,
                  description=body.description,
                  lat=six_decimal_coordinate(body.latitude, 90),
                  lon=six_decimal_coordinate(body.longitude, 180),
                  layout=body.building_layout,building_type=body.building_type,
                  total_floors=body.total_floors,gender=body.gender_policy,settlement_category=settlement_category)
    try:
        db.execute(text('''UPDATE dorm_booking.buildings SET
            name=:name,address=:address,district=:district,
            description=:description,latitude=:lat,longitude=:lon,
            building_layout=:layout,building_type=:building_type,total_floors=:total_floors,
            gender_policy=:gender,settlement_category=:settlement_category
            WHERE id=:id AND organization_id=:org'''), values)
        log(db,u,'BUILDING_UPDATED','buildings',building_id)
        db.commit()
        return {'ok':True}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


class GuestBuildingPolicy(BaseModel):
    allow_guests: bool


@app.put('/api/admin/buildings/{building_id}/guest-access')
def admin_building_guest_access(building_id: int, body: GuestBuildingPolicy,
                                db: Session = Depends(db_session), u: dict = Depends(current_user)):
    oid = org_admin(u)
    building = row(db, """SELECT id,allow_guests FROM dorm_booking.buildings
        WHERE id=:id AND organization_id=:org FOR UPDATE""", id=building_id, org=oid)
    if not building:
        fail('Общежитие не найдено', 404)
    if building['allow_guests'] and not body.allow_guests:
        count = scalar(db, """SELECT count(*) FROM dorm_booking.bookings bk
            JOIN dorm_booking.users guest ON guest.id=bk.person_user_id AND guest.role='GUEST'
            JOIN dorm_booking.tariffs t ON t.id=bk.tariff_id
            WHERE t.building_id=:id AND bk.status IN ('PENDING_ADMIN','CONFIRMED')""",id=building_id)
        if count:
            fail('Нельзя запретить гостей: имеются действующие гостевые бронирования', 409)
    try:
        db.execute(text("""UPDATE dorm_booking.buildings SET allow_guests=:enabled
            WHERE id=:id AND organization_id=:org"""),
            {'enabled':body.allow_guests,'id':building_id,'org':oid})
        log(db,u,'BUILDING_GUEST_POLICY_UPDATED','buildings',building_id,
            'Размещение гостей разрешено' if body.allow_guests else 'Размещение гостей запрещено')
        db.commit()
        return {'ok':True,'allow_guests':body.allow_guests}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


class BuildingStatusIn(BaseModel):
    status: str


@app.put('/api/admin/buildings/{building_id}/status')
def admin_building_status(building_id: int, body: BuildingStatusIn,
                          db: Session = Depends(db_session), u: dict = Depends(current_user)):
    """Only this organization's admin may activate/deactivate a building.

    Existing applications block deactivation to avoid hiding a committed placement.
    """
    oid = org_admin(u)
    if body.status not in ('ACTIVE', 'INACTIVE'):
        fail('Допустимые статусы: ACTIVE и INACTIVE')
    building = row(db, 'SELECT id,status,address,district,latitude,longitude FROM dorm_booking.buildings '
                       'WHERE id=:id AND organization_id=:o', id=building_id, o=oid)
    if not building:
        fail('Здание не найдено', 404)
    if body.status == 'ACTIVE':
        errors = building_location_errors(building)
        if errors:
            fail('Не выполнены условия публикации:\n'+'\n'.join(errors),409)
        if student_dormitory_assignment_required(db, oid):
            category = scalar(db, 'SELECT settlement_category FROM dorm_booking.buildings WHERE id=:id AND organization_id=:org', id=building_id, org=oid)
            if not category:
                fail('Перед публикацией укажите категорию заселения общежития.',409)
    if body.status == 'INACTIVE':
        pending = scalar(db, '''SELECT count(*) FROM dorm_booking.bookings bk
            JOIN dorm_booking.tariffs t ON t.id=bk.tariff_id
            WHERE t.building_id=:building AND bk.status IN ('PENDING_ADMIN','CONFIRMED')''',
            building=building_id)
        if pending:
            fail('Нельзя отключить здание с действующими или ожидающими заявками', 409)
    try:
        db.execute(text('UPDATE dorm_booking.buildings SET status=:status WHERE id=:id'),
                   {'status': body.status, 'id': building_id})
        log(db, u, 'BUILDING_STATUS_UPDATED', 'buildings', building_id,
            'Изменён статус здания', {'status': body.status})
        db.commit()
        return {'ok': True, 'status': body.status}
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


@app.get('/api/guest/accesses/mine')
def guest_accesses_mine(db: Session = Depends(db_session), u: dict = Depends(current_user)):
    roles(u, 'GUEST')
    accesses = rows(db, """SELECT id, host_organization_id, status, starts_at, expires_at,
               (starts_at AT TIME ZONE :tz)::date AS check_in,
               (expires_at AT TIME ZONE :tz)::date AS check_out,
               (admin_approved_at IS NOT NULL) AS approved
        FROM dorm_booking.guest_accesses WHERE guest_user_id=:uid
        ORDER BY starts_at,id""", uid=u['id'], tz=require_env('DEFAULT_TIMEZONE'))
    rules = row(db, """SELECT start_min_days,guest_max_days FROM dorm_booking.booking_rules
        WHERE organization_id=:org""", org=u['organization_id']) or {}
    earliest = clock_date(db) + timedelta(days=int(rules.get('start_min_days', 1)))
    max_days = int(rules.get('guest_max_days') or 7)
    for access in accesses:
        start = max(access['check_in'], earliest)
        finish = min(access['check_out'], start + timedelta(days=max_days))
        if access['status'] == 'ACTIVE' and access['approved'] and finish > start:
            access['bookable_check_in'] = start.isoformat()
            access['bookable_check_out'] = finish.isoformat()
        else:
            access['bookable_check_in'] = None
            access['bookable_check_out'] = None
    return accesses


import roommates
roommates.register(app, db_session, current_user)


class OneCHierarchyIn(BaseModel):
    building_name: str = Field(min_length=1,max_length=200)
    floor_number: int
    block_name: Optional[str] = Field(default=None,max_length=150)
    room_number: str = Field(min_length=1,max_length=100)
    category_id: Optional[int] = Field(default=None,gt=0)
    capacity: Optional[int] = Field(default=None,ge=1,le=50)
    address: str = Field(default='',max_length=500)
    district: str = Field(default='',max_length=200)
    latitude: Optional[float] = Field(default=None,ge=-90,le=90)
    longitude: Optional[float] = Field(default=None,ge=-180,le=180)
    settlement_category: Optional[str] = None
    building_layout: Literal['CORRIDOR','BLOCK','APARTMENT','MIXED'] = 'MIXED'


class OneCCreateHierarchyBedIn(BaseModel):
    hierarchy: OneCHierarchyIn
    bed_number: str = Field(min_length=1,max_length=64)
    gender_policy: Literal['ANY','MALE','FEMALE'] = 'ANY'


@app.get('/api/admin/onec/inventory-hierarchy')
def onec_inventory_hierarchy(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    return {
        'buildings':rows(db,"SELECT id,name,building_layout,status,address,district,latitude,longitude,settlement_category FROM dorm_booking.buildings WHERE organization_id=:o ORDER BY name,id",o=oid),
        'floors':rows(db,"SELECT id,building_id,floor_number,status FROM dorm_booking.floors WHERE organization_id=:o ORDER BY floor_number,id",o=oid),
        'blocks':rows(db,"SELECT id,building_id,floor_id,name,status FROM dorm_booking.blocks WHERE organization_id=:o ORDER BY name,id",o=oid),
        'categories':rows(db,"SELECT id,name FROM dorm_booking.comfort_categories WHERE organization_id=:o AND is_active ORDER BY name,id",o=oid),
        'settlement_category_required':student_dormitory_assignment_required(db,oid),
    }


def _onec_unique_match(db,query,**params):
    matches=rows(db,query,**params)
    if len(matches)>1:
        fail('Найдено несколько объектов с таким названием. Выберите существующую комнату по ID.',409)
    return matches[0] if matches else None


def _onec_resolve_room(db, u, oid, h):
    building_name=h.building_name.strip(); room_number=h.room_number.strip(); block_name=(h.block_name or '').strip()
    if not building_name or not room_number: fail('Укажите общежитие и комнату',422)
    building=_onec_unique_match(db,"SELECT id,status,address,district,latitude,longitude,settlement_category FROM dorm_booking.buildings WHERE organization_id=:o AND lower(trim(name))=lower(:n) FOR UPDATE",o=oid,n=building_name)
    if building and building['status']=='ARCHIVED': fail('Здание выведено из эксплуатации',409)
    bid=building['id'] if building else _add_building(NewBuilding(name=building_name,address=h.address,district=h.district,latitude=h.latitude,longitude=h.longitude,building_layout=h.building_layout,settlement_category=h.settlement_category),db,u,commit=False)['id']
    # Complete an incomplete existing building in the same form, without overwriting
    # previously saved real location metadata.
    if building:
        updates={'address':building.get('address') or h.address,'district':building.get('district') or h.district,
                 'latitude':building.get('latitude') if building.get('latitude') is not None else h.latitude,
                 'longitude':building.get('longitude') if building.get('longitude') is not None else h.longitude,
                 'settlement_category':building.get('settlement_category') or h.settlement_category}
        if any(updates[k]!=building.get(k) for k in updates):
            if updates['settlement_category']:
                updates['settlement_category']=resolve_building_settlement_category(updates['settlement_category'],student_dormitory_assignment_required(db,oid))
            db.execute(text("""UPDATE dorm_booking.buildings SET address=:address,district=:district,latitude=:latitude,
                longitude=:longitude,settlement_category=:settlement_category WHERE id=:id AND organization_id=:org"""),
                {**updates,'id':bid,'org':oid})
    floor=_onec_unique_match(db,"SELECT id,status FROM dorm_booking.floors WHERE organization_id=:o AND building_id=:b AND floor_number=:n FOR UPDATE",o=oid,b=bid,n=h.floor_number)
    if floor and floor['status']=='ARCHIVED': fail('Этаж выведен из эксплуатации',409)
    fid=floor['id'] if floor else _add_floor(NewFloor(building_id=bid,floor_number=h.floor_number),db,u,commit=False)['id']
    blid=None
    if block_name:
        block=_onec_unique_match(db,"SELECT id,status FROM dorm_booking.blocks WHERE organization_id=:o AND floor_id=:f AND lower(trim(name))=lower(:n) FOR UPDATE",o=oid,f=fid,n=block_name)
        if block and block['status']=='ARCHIVED': fail('Блок выведен из эксплуатации',409)
        blid=block['id'] if block else _add_block(NewBlock(building_id=bid,floor_id=fid,name=block_name),db,u,commit=False)['id']
    room=_onec_unique_match(db,"""SELECT id,status,capacity,comfort_category_id FROM dorm_booking.rooms WHERE organization_id=:o AND floor_id=:f AND block_id IS NOT DISTINCT FROM CAST(:bl AS bigint) AND lower(trim(room_number))=lower(:n) FOR UPDATE""",o=oid,f=fid,bl=blid,n=room_number)
    if room:
        if room['status']=='ARCHIVED': fail('Комната выведена из эксплуатации',409)
        rid=room['id']
    else:
        if not h.category_id or not h.capacity: fail('Для новой комнаты укажите вместимость и категорию комфортности',422)
        if not scalar(db,"SELECT 1 FROM dorm_booking.comfort_categories WHERE organization_id=:o AND id=:c AND is_active",o=oid,c=h.category_id): fail('Выберите активную категорию комфортности',422)
        rid=_add_room(NewRoom(building_id=bid,floor_id=fid,block_id=blid,category_id=h.category_id,room_number=room_number,capacity=h.capacity),db,u,commit=False)['id']
    return rid



def _onec_activate_room_hierarchy(db,u,oid,room_id):
    """An entered bed implies its physical hierarchy is in service.
    Existing archived parents and invalid mandatory attributes are not bypassed.
    """
    item=row(db,"""SELECT r.id,r.building_id,r.floor_id,r.block_id,r.status AS room_status,
         r.comfort_category_id,cc.is_active AS category_active,
         bu.status AS building_status,bu.address,bu.district,bu.latitude,bu.longitude,bu.settlement_category,
         f.status AS floor_status,bl.status AS block_status
        FROM dorm_booking.rooms r JOIN dorm_booking.buildings bu ON bu.id=r.building_id AND bu.organization_id=r.organization_id
        JOIN dorm_booking.floors f ON f.id=r.floor_id AND f.organization_id=r.organization_id
        LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id AND bl.organization_id=r.organization_id
        LEFT JOIN dorm_booking.comfort_categories cc ON cc.id=r.comfort_category_id AND cc.organization_id=r.organization_id
        WHERE r.id=:id AND r.organization_id=:org FOR UPDATE OF r,bu,f""",id=room_id,org=oid)
    if not item: fail('Комната не найдена в вашей организации',404)
    if any(item.get(k)=='ARCHIVED' for k in ('building_status','floor_status','block_status','room_status')):
        fail('Родительский объект выведен из эксплуатации',409)
    errors=building_location_errors(item)
    if student_dormitory_assignment_required(db,oid) and not item['settlement_category']:
        errors.append('Укажите категорию заселения общежития')
    if not item['comfort_category_id'] or not item['category_active']:
        errors.append('Назначьте комнате активную категорию комфортности')
    if errors:
        fail('Для ввода в эксплуатацию заполните обязательные характеристики: '+ '; '.join(errors),409)
    for table,object_id,status in (
        ('buildings',item['building_id'],item['building_status']),
        ('floors',item['floor_id'],item['floor_status']),
        ('blocks',item['block_id'],item['block_status']),
        ('rooms',item['id'],item['room_status'])):
        if object_id is not None and status!='ACTIVE':
            # 1C can fill a physical block room by room; upper capacity, gender and
            # location constraints still apply in PostgreSQL.
            db.execute(text(f"UPDATE dorm_booking.{table} SET status='ACTIVE' WHERE id=:id AND organization_id=:org"),
                {'id':object_id,'org':oid})
            log(db,u,'ONEC_STRUCTURE_ACTIVATED',table,object_id,details={'room_id':room_id})


def _onec_try_publish_bed(db,u,oid,bed_id,*,room_id=None):
    # In-service and bookable remain separate. Publish only when ordinary
    # availability/tariff validation and the original DB procedure allow it.
    status=scalar(db,'SELECT status FROM dorm_booking.beds WHERE id=:id AND organization_id=:org',id=bed_id,org=oid)
    if status=='ACTIVE':return {'published':True,'publication_errors':[]}
    if status=='ARCHIVED':return {'published':False,'publication_errors':['Место выведено из эксплуатации']}
    # Legacy draft beds created before v12.1.2 can also be completed by
    # assigning a tariff. Keep the valid tariff even if the older hierarchy
    # lacks required physical metadata.
    if room_id is not None:
        try:
            with db.begin_nested():
                _onec_activate_room_hierarchy(db,u,oid,room_id)
        except HTTPException as exc:
            return {'published':False,'publication_errors':[str(exc.detail)]}
        except SQLAlchemyError as exc:
            return {'published':False,'publication_errors':[str(wrap_db_error(exc).detail)]}
    errors=bed_publication_errors(db,oid,[bed_id])
    if not errors:
        try:
            with db.begin_nested():
                scalar(db,'SELECT dorm_booking.set_bed_publication(:bid,:actor,:publish)',bid=bed_id,actor=u['id'],publish=True)
                log(db,u,'BEDS_PUBLISHED','beds',bed_id,details={'source':'onec','automatic':True})
            return {'published':True,'publication_errors':[]}
        except SQLAlchemyError as exc:
            errors=[str(wrap_db_error(exc).detail)]
    return {'published':False,'publication_errors':errors}


@app.post('/api/admin/onec/beds/create-room')
def onec_create_bed_in_room(body:NewBed,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    if not (body.bed_number or '').strip():fail('Укажите номер койко-места',422)
    try:
        db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended('onec-hierarchy:' || CAST(:org AS text),0))"),{'org':oid})
        _onec_activate_room_hierarchy(db,u,oid,body.room_id)
        if scalar(db,"SELECT 1 FROM dorm_booking.beds WHERE organization_id=:o AND room_id=:r AND lower(trim(bed_number))=lower(:n)",o=oid,r=body.room_id,n=body.bed_number.strip()):
            fail('Койко-место с таким номером уже существует в комнате',409)
        result=_add_bed(body,db,u,commit=False)
        db.commit();return result
    except HTTPException:
        db.rollback();raise
    except SQLAlchemyError as exc:
        db.rollback();raise wrap_db_error(exc)


class OneCBedOperationIn(BaseModel):
    action: Literal['ARCHIVE','RESTORE']


@app.post('/api/admin/onec/beds/{bed_id}/operation')
def onec_bed_operation(bed_id:int,body:OneCBedOperationIn,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    if body.action=='ARCHIVE':
        return direct_bed_publication(PublishRequest(bed_ids=[bed_id],action='ARCHIVE'),db,u)
    try:
        db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended('onec-hierarchy:' || CAST(:org AS text),0))"),{'org':oid})
        bed=row(db,'SELECT id,room_id,status FROM dorm_booking.beds WHERE id=:id AND organization_id=:org FOR UPDATE',id=bed_id,org=oid)
        if not bed:fail('Койко-место не найдено',404)
        if bed['status']!='ARCHIVED':fail('Место уже находится в эксплуатации',409)
        _onec_activate_room_hierarchy(db,u,oid,bed['room_id'])
        db.execute(text("UPDATE dorm_booking.beds SET status='INACTIVE' WHERE id=:id AND organization_id=:org"),{'id':bed_id,'org':oid})
        log(db,u,'BEDS_RESTORED','beds',bed_id,details={'source':'onec'})
        publication=_onec_try_publish_bed(db,u,oid,bed_id)
        db.commit()
        return {'ok':True,**publication}
    except HTTPException:
        db.rollback();raise
    except SQLAlchemyError as exc:
        db.rollback();raise wrap_db_error(exc)

@app.post('/api/admin/onec/beds/create-hierarchy')
def onec_create_hierarchy_bed(body:OneCCreateHierarchyBedIn,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u); h=body.hierarchy
    building_name=h.building_name.strip(); room_number=h.room_number.strip(); block_name=(h.block_name or '').strip()
    if not building_name or not room_number or not body.bed_number.strip():
        fail('Укажите общежитие, комнату и номер койко-места',422)
    try:
        # Serialize concurrent connector creation within the organization.
        db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended('onec-hierarchy:' || CAST(:org AS text),0))"),{'org':oid})
        rid=_onec_resolve_room(db,u,oid,h)
        _onec_activate_room_hierarchy(db,u,oid,rid)
        if scalar(db,"SELECT 1 FROM dorm_booking.beds WHERE organization_id=:o AND room_id=:r AND lower(trim(bed_number))=lower(:n)",o=oid,r=rid,n=body.bed_number.strip()):
            fail('Койко-место с таким номером уже существует в комнате',409)
        result=_add_bed(NewBed(room_id=rid,bed_number=body.bed_number,gender_policy=body.gender_policy),db,u,commit=False)
        db.commit()
        return result
    except HTTPException:
        db.rollback(); raise
    except SQLAlchemyError as exc:
        db.rollback(); raise wrap_db_error(exc)



class OneCEditHierarchyBedIn(BedEdit):
    hierarchy: OneCHierarchyIn


@app.put('/api/admin/onec/beds/{bed_id}')
def onec_edit_hierarchy_bed(bed_id:int, body:OneCEditHierarchyBedIn, db:Session=Depends(db_session), u:dict=Depends(current_user)):
    oid=org_admin(u)
    if body.gender_policy not in (None,'ANY','MALE','FEMALE') or not body.bed_number.strip():
        fail('Укажите корректный номер и ограничение по полу',422)
    try:
        db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended('onec-hierarchy:' || CAST(:org AS text),0))"),{'org':oid})
        bed=row(db,"SELECT id,room_id,status FROM dorm_booking.beds WHERE id=:id AND organization_id=:o FOR UPDATE",id=bed_id,o=oid)
        if not bed: fail('Койко-место не найдено',404)
        if bed['status']=='ARCHIVED':fail('Сначала введите койко-место в эксплуатацию',409)
        rid=_onec_resolve_room(db,u,oid,body.hierarchy)
        target=row(db,"SELECT id,building_id,comfort_category_id,capacity FROM dorm_booking.rooms WHERE id=:r FOR UPDATE",r=rid)
        category=body.hierarchy.category_id or target['comfort_category_id']
        capacity=body.hierarchy.capacity or target['capacity']
        moving=rid!=bed['room_id']
        shared_change=category!=target['comfort_category_id'] or capacity!=target['capacity']
        if moving or shared_change:
            affected=[bed_id]
            if shared_change:
                affected=list(set(affected+[r['id'] for r in rows(db,"SELECT id FROM dorm_booking.beds WHERE room_id=:r FOR UPDATE",r=rid)]))
            if scalar(db,"""SELECT EXISTS(SELECT 1 FROM dorm_booking.bed_periods WHERE bed_id=ANY(CAST(:ids AS bigint[])) AND status='ACTIVE' AND check_out_date>(now() AT TIME ZONE 'Europe/Moscow')::date)
                OR EXISTS(SELECT 1 FROM dorm_booking.quota_pool_beds WHERE bed_id=ANY(CAST(:ids AS bigint[])))
                OR EXISTS(SELECT 1 FROM dorm_booking.university_bed_transfers WHERE bed_id=ANY(CAST(:ids AS bigint[])))""",ids=affected):
                fail('Для переноса или изменения общих характеристик сначала освободите затронутые места от действующих периодов, пулов и передач.',409)
            if moving and scalar(db,"SELECT EXISTS(SELECT 1 FROM dorm_booking.bed_periods WHERE bed_id=:id)",id=bed_id):
                fail('Нельзя переносить место с историей проживания: создайте новое место, чтобы сохранить адрес исторических заявок.',409)
            count=scalar(db,"SELECT count(*) FROM dorm_booking.beds WHERE room_id=:r AND id<>:id",r=rid,id=bed_id)
            if count+1>capacity: fail('В выбранной комнате недостаточно вместимости',409)
            if not scalar(db,"SELECT 1 FROM dorm_booking.comfort_categories WHERE id=:c AND organization_id=:o AND is_active",c=category,o=oid):
                fail('Выберите активную категорию комфортности',422)
            if shared_change:
                # Never silently invalidate tariffs of other beds in the room.
                if scalar(db,"""SELECT EXISTS(SELECT 1 FROM dorm_booking.beds b JOIN dorm_booking.bed_tariff_links l ON l.bed_id=b.id
                    JOIN dorm_booking.tariffs t ON t.id=l.tariff_id WHERE b.room_id=:r AND b.id<>:id
                    AND (t.comfort_category_id IS DISTINCT FROM :c OR t.room_capacity<>:cap))""",r=rid,id=bed_id,c=category,cap=capacity):
                    fail('У других мест комнаты есть несовместимые тарифы. Сначала снимите эти тарифы.',409)
                # The room tariff guard also checks the edited bed; detach its old links before modifying shared characteristics.
                if not moving: replace_inventory_tariffs(db,'bed',bed_id,oid,[])
                db.execute(text("UPDATE dorm_booking.rooms SET comfort_category_id=:c,capacity=:cap WHERE id=:r"),{'c':category,'cap':capacity,'r':rid})
        if scalar(db,"SELECT EXISTS(SELECT 1 FROM dorm_booking.beds WHERE room_id=:r AND id<>:id AND lower(trim(bed_number))=lower(:n))",r=rid,id=bed_id,n=body.bed_number.strip()):
            fail('В выбранной комнате уже есть место с таким номером',409)
        ids=body.tariff_ids if body.tariff_ids is not None else ([body.tariff_id] if body.tariff_id else [])
        if ids: ids=validate_assigned_tariffs(db,oid,target['building_id'],category,capacity,ids)
        # Draft after structural changes; publication should be revalidated.
        replace_inventory_tariffs(db,'bed',bed_id,oid,[])
        db.execute(text("""UPDATE dorm_booking.beds SET room_id=:r,bed_number=:n,
            gender_policy=COALESCE(:g,gender_policy_declared),tariff_id=:t,
            status=CASE WHEN :draft AND status='ACTIVE' THEN 'DRAFT' ELSE status END
            WHERE id=:id AND organization_id=:o"""),{'r':rid,'n':body.bed_number.strip(),'g':body.gender_policy,'t':ids[0] if ids else None,'draft':moving or shared_change or not ids,'id':bed_id,'o':oid})
        replace_inventory_tariffs(db,'bed',bed_id,oid,ids)
        log(db,u,'ONEC_BED_EDITED','beds',bed_id,details={'room_id':rid,'tariff_ids':ids})
        _onec_activate_room_hierarchy(db,u,oid,rid)
        publication=_onec_try_publish_bed(db,u,oid,bed_id) if ids else {'published':False,'publication_errors':['Назначьте активный совместимый тариф']}
        db.commit(); return {'ok':True,'id':bed_id,**publication}
    except HTTPException:
        db.rollback(); raise
    except SQLAlchemyError as exc:
        db.rollback(); raise wrap_db_error(exc)


class OneCSettlementIn(BaseModel):
    login: str = Field(min_length=1,max_length=160)


def _onec_settlement_candidate(db, oid, bed_id, login, lock=False):
    login=login.strip().lower()
    if not login: fail('Введите логин студента',422)
    if lock:
        db.execute(text('SELECT pg_advisory_xact_lock(hashtext(:org),hashtext(:login))'),{'org':str(oid),'login':login})
    bed=row(db,"""SELECT b.id,b.status,bu.organization_id,bu.settlement_category,
        dorm_booking.effective_bed_gender_policy(b.id) AS gender_policy,
        r.status AS room_status,f.status AS floor_status,bl.status AS block_status,bu.status AS building_status
        FROM dorm_booking.beds b JOIN dorm_booking.rooms r ON r.id=b.room_id
        JOIN dorm_booking.buildings bu ON bu.id=r.building_id JOIN dorm_booking.floors f ON f.id=r.floor_id
        LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id WHERE b.id=:id AND b.organization_id=:o"""
        +(" FOR UPDATE OF b" if lock else ""),id=bed_id,o=oid)
    if not bed: fail('Койко-место не найдено',404)
    if any(bed.get(k)=='ARCHIVED' for k in ('status','room_status','floor_status','block_status','building_status')):
        fail('Место или его общежитие выведено из эксплуатации.',409)
    if scalar(db,"SELECT EXISTS(SELECT 1 FROM dorm_booking.quota_pool_beds WHERE bed_id=:id) OR EXISTS(SELECT 1 FROM dorm_booking.university_bed_transfers WHERE bed_id=:id)",id=bed_id):
        fail('Место закреплено за пулом или передано другому вузу.',409)
    restriction=student_restriction(db,{'role':'STUDENT','organization_id':oid,'login':login})
    if restriction.get('settlement_blocked'):
        fail('Студенту запрещено поселение: '+restriction.get('message','ограничение в реестре'),409)
    cards=rows(db,STUDENT_LOGIN_CARDS_SQL.replace("AND role='STUDENT' AND deleted_at IS NULL","AND role='STUDENT' AND status='ACTIVE' AND deleted_at IS NULL"),org=oid,login=login)
    if not cards: fail('Активный студент с указанным логином не найден.',404)
    today=datetime.now(ZoneInfo('Europe/Moscow')).date()
    reasons=[]; candidates=[]
    for card in cards:
        policy=student_settlement_policy(db,card)
        allowed,reason=student_card_building_permission(card,bed,policy,today)
        if not allowed: reasons.append(reason); continue
        if policy.get('enabled') and today<policy['start_date']:
            reasons.append('Назначенный период поселения ещё не начался'); continue
        computed=student_card_booking_period(db,card,today,policy=policy)
        if not computed: reasons.append('Не удалось определить допустимый период проживания по карточке студента и правилам вуза'); continue
        finish=computed[0]
        candidates.append((finish,card,policy))
    if not candidates: fail('; '.join(dict.fromkeys(reasons)) or 'Студент не соответствует правилам поселения',409)
    finish,card,policy=max(candidates,key=lambda x:x[0])
    args={'bed':bed_id,'start':today,'end':finish,'o':oid,'login':login}
    if scalar(db,"""SELECT EXISTS(SELECT 1 FROM dorm_booking.bed_periods WHERE bed_id=:bed AND status='ACTIVE'
       AND check_out_date>:start)""",**args):
        fail('Место занято, забронировано или имеет будущий активный период.',409)
    if scalar(db,"""SELECT EXISTS(SELECT 1 FROM dorm_booking.bookings bk
        JOIN dorm_booking.users u ON u.id=bk.person_user_id
        WHERE u.organization_id=:o AND u.role='STUDENT' AND lower(u.login)=lower(:login)
          AND bk.status IN ('PENDING_ADMIN','CONFIRMED') AND bk.actual_check_in_at IS NULL)
        OR EXISTS(SELECT 1 FROM dorm_booking.bed_periods p
        JOIN dorm_booking.users u ON u.id=p.existing_user_id
        WHERE u.organization_id=:o AND u.role='STUDENT' AND lower(u.login)=lower(:login)
          AND p.period_type='EXISTING_OCCUPANCY' AND p.status='ACTIVE'
          AND p.check_in_date>:start AND p.check_in_date<:end)""",**args):
        fail('У студента уже есть действующая бронь без заселения или будущий период проживания. Используйте её для заселения либо сначала отмените.',409)
    person={'id':card['id'],'organization_id':oid,'role':'STUDENT','login':login}
    relocation_count=scalar(db,f"""SELECT count(*) FROM dorm_booking.bed_periods bp
        LEFT JOIN dorm_booking.bookings bk ON bk.bed_period_id=bp.id
        JOIN dorm_booking.users p ON p.id=COALESCE(bp.existing_user_id,bk.person_user_id)
        WHERE {CURRENT_RESIDENT_IDENTITY_SQL} AND {CURRENT_RESIDENCE_SQL}""",**_residence_identity_params(person))
    return {'user_id':card['id'],'login':login,'check_in_date':today,'check_out_date':finish,'assigned_start_date':policy.get('start_date'),'relocation_count':int(relocation_count or 0)}



@app.post('/api/admin/onec/beds/{bed_id}/settlement-check')
def onec_settlement_check(bed_id:int, body:OneCSettlementIn, db:Session=Depends(db_session), u:dict=Depends(current_user)):
    return _onec_settlement_candidate(db,org_admin(u),bed_id,body.login)


@app.post('/api/admin/onec/beds/{bed_id}/settle')
def onec_settle(bed_id:int, body:OneCSettlementIn, db:Session=Depends(db_session), u:dict=Depends(current_user)):
    oid=org_admin(u)
    try:
        data=_onec_settlement_candidate(db,oid,bed_id,body.login,lock=True)
        person={'id':data['user_id'],'organization_id':oid,'login':data['login'],'role':'STUDENT'}
        relocated=_complete_previous_residences(db,u,person)
        tariff=row(db,"""SELECT t.amount,t.billing_unit FROM dorm_booking.beds b
            JOIN dorm_booking.rooms r ON r.id=b.room_id
            JOIN dorm_booking.users p ON p.id=:uid
            JOIN dorm_booking.tariffs t ON t.id=dorm_booking.assigned_tariff_id(
              'EXACT_BED',b.id,b.organization_id,r.building_id,r.comfort_category_id,
              CAST(r.capacity AS smallint),p.education_basis,p.citizenship_category,:start)
            WHERE b.id=:bed""",uid=data['user_id'],start=data['check_in_date'],bed=bed_id) or {}
        period_id=scalar(db,"""INSERT INTO dorm_booking.bed_periods(organization_id,bed_id,check_in_date,check_out_date,period_type,status,existing_user_id,created_by,note,onec_tariff_amount_snapshot,onec_tariff_unit_snapshot)
          VALUES (:o,:bed,:start,:end,'EXISTING_OCCUPANCY','ACTIVE',:uid,:actor,'1С: поселение без бронирования',:amount,:unit) RETURNING id""",
          o=oid,bed=bed_id,start=data['check_in_date'],end=data['check_out_date'],uid=data['user_id'],actor=u['id'],
          amount=tariff.get('amount'),unit=tariff.get('billing_unit'))
        data['relocation_count']=relocated
        log(db,u,'ONEC_DIRECT_SETTLEMENT','beds',bed_id,details={'period_id':period_id,'user_id':data['user_id']})
        db.commit(); return {'ok':True,'period_id':period_id,**data}
    except HTTPException:
        db.rollback(); raise
    except SQLAlchemyError as exc:
        db.rollback(); raise wrap_db_error(exc)


class OneCEvictIn(BaseModel):
    period_id: int = Field(gt=0)


@app.post('/api/admin/onec/beds/{bed_id}/evict')
def onec_evict(bed_id:int, body:OneCEvictIn, db:Session=Depends(db_session), u:dict=Depends(current_user)):
    oid=org_admin(u)
    try:
        bed=row(db,"SELECT id FROM dorm_booking.beds WHERE id=:id AND organization_id=:o FOR UPDATE",id=bed_id,o=oid)
        if not bed: fail('Койко-место не найдено',404)
        if scalar(db,"SELECT EXISTS(SELECT 1 FROM dorm_booking.university_bed_transfers WHERE bed_id=:id)",id=bed_id):
            fail('Место передано другому вузу',409)
        period=row(db,"""SELECT p.id,p.period_type,bk.id AS booking_id,bk.status AS booking_status,
            bk.actual_check_in_at,bk.management_organization_id,bk.quota_slot_period_id
            FROM dorm_booking.bed_periods p LEFT JOIN dorm_booking.bookings bk ON bk.bed_period_id=p.id
            WHERE p.id=:p AND p.bed_id=:b AND p.organization_id=:o AND p.status='ACTIVE'
            AND p.check_in_date<=(now() AT TIME ZONE 'Europe/Moscow')::date
            AND p.check_out_date>(now() AT TIME ZONE 'Europe/Moscow')::date FOR UPDATE OF p""",p=body.period_id,b=bed_id,o=oid)
        if not period or not (period['period_type']=='EXISTING_OCCUPANCY' or (period['booking_status']=='CONFIRMED' and period['actual_check_in_at'] and period['management_organization_id']==oid)):
            fail('Текущий период проживания изменился или место не занято. Обновите реестр.',409)
        # Mark only the verified current period. The existing booking release trigger
        # then completes it without cancellation or a refund, preserving booked dates.
        db.execute(text("UPDATE dorm_booking.bed_periods SET onec_evicted_at=now() WHERE id=:p AND status='ACTIVE'"),{'p':period['id']})
        if period['booking_id']:
            if period['quota_slot_period_id']:
                db.execute(text("UPDATE dorm_booking.quota_slot_periods SET onec_evicted_at=now() WHERE id=:id AND status='ACTIVE'"),{'id':period['quota_slot_period_id']})
            if not scalar(db,"UPDATE dorm_booking.bookings SET status='COMPLETED' WHERE id=:id AND status='CONFIRMED' AND actual_check_in_at IS NOT NULL RETURNING id",id=period['booking_id']):
                fail('Бронирование изменилось. Обновите реестр.',409)
            if period['quota_slot_period_id']:
                db.execute(text("UPDATE dorm_booking.quota_slot_periods SET status='COMPLETED' WHERE id=:id AND status='ACTIVE'"),{'id':period['quota_slot_period_id']})
        db.execute(text("UPDATE dorm_booking.bed_periods SET status='COMPLETED' WHERE id=:p AND status='ACTIVE'"),{'p':period['id']})
        log(db,u,'ONEC_EVICTION','beds',bed_id,details={'period_id':period['id']})
        db.commit(); return {'ok':True}
    except HTTPException:
        db.rollback(); raise
    except SQLAlchemyError as exc:
        db.rollback(); raise wrap_db_error(exc)


class OneCDeleteBedIn(BaseModel):
    allow_building_delete: bool = False


@app.delete('/api/admin/onec/beds/{bed_id}')
def onec_delete_bed(bed_id: int, body: OneCDeleteBedIn, db: Session = Depends(db_session),
                    u: dict = Depends(current_user)):
    """Hard-delete unused inventory only; never delete booking/occupancy history."""
    oid = org_admin(u)
    try:
        db.execute(text("SET LOCAL lock_timeout = '10s'"))
        # Same organization lock as connector hierarchy creation; parent locks
        # additionally prevent FK inserts from ordinary site actions.
        db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended('onec-hierarchy:' || CAST(:org AS text),0))"), {'org': oid})
        target = row(db, """SELECT b.id, b.room_id, r.building_id
            FROM dorm_booking.beds b JOIN dorm_booking.rooms r ON r.id=b.room_id
            WHERE b.id=:id AND b.organization_id=:org AND r.organization_id=:org""", id=bed_id, org=oid)
        if not target:
            fail('Койко-место не найдено в вашей организации', 404)
        bid, rid = target['building_id'], target['room_id']
        params = {'org': oid, 'building': bid, 'room': rid, 'bed': bed_id}
        # Lock the hierarchy from parent to child. Count in a separate statement
        # after locks are acquired, including unpublished/archived beds.
        if not row(db, "SELECT id FROM dorm_booking.buildings WHERE id=:building AND organization_id=:org FOR UPDATE", **params):
            fail('Общежитие не найдено', 404)
        for table in ('floors', 'blocks', 'rooms'):
            db.execute(text(f"SELECT id FROM dorm_booking.{table} WHERE building_id=:building AND organization_id=:org ORDER BY id FOR UPDATE"), params)
        all_beds = rows(db, """SELECT b.id,b.room_id FROM dorm_booking.beds b
            JOIN dorm_booking.rooms r ON r.id=b.room_id
            WHERE r.building_id=:building AND b.organization_id=:org
            ORDER BY b.id FOR UPDATE OF b""", **params)
        if not any(b['id']==bed_id and b['room_id']==rid for b in all_beds):
            fail('Койко-место уже удалено или перемещено. Обновите реестр.', 409)
        last_building = len(all_beds)==1
        last_room = not any(b['id']!=bed_id and b['room_id']==rid for b in all_beds)
        if last_building and not body.allow_building_delete:
            fail('Это последнее койко-место в общежитии. Обновите реестр и подтвердите удаление общежития.', 409)

        if scalar(db, """SELECT EXISTS(SELECT 1 FROM dorm_booking.bed_periods bp
            LEFT JOIN dorm_booking.bookings bk ON bk.bed_period_id=bp.id
            WHERE bp.bed_id=:bed AND bp.organization_id=:org AND
            ((bp.status='ACTIVE' AND bp.check_out_date>(now() AT TIME ZONE 'Europe/Moscow')::date)
             OR bk.status IN ('PENDING_ADMIN','CONFIRMED')))""", **params):
            fail('Нельзя удалить место: имеется действующее или будущее бронирование, заселение либо иной активный период.', 409)
        if scalar(db, "SELECT EXISTS(SELECT 1 FROM dorm_booking.bed_periods WHERE bed_id=:bed AND organization_id=:org)", **params):
            fail('Нельзя физически удалить место с историей периодов или бронирований. Используйте «Вывести из эксплуатации».', 409)
        if scalar(db, "SELECT EXISTS(SELECT 1 FROM dorm_booking.quota_pool_beds WHERE bed_id=:bed)", **params):
            fail('Сначала исключите койко-место из физического пула.', 409)
        if scalar(db, "SELECT EXISTS(SELECT 1 FROM dorm_booking.university_bed_transfers WHERE bed_id=:bed)", **params):
            fail('Сначала отзовите передачу койко-места другой организации.', 409)

        room_ids = ([r['id'] for r in rows(db, "SELECT id FROM dorm_booking.rooms WHERE building_id=:building AND organization_id=:org", **params)]
                    if last_building else [rid] if last_room else [])
        params['room_ids'] = room_ids
        if room_ids and scalar(db, "SELECT EXISTS(SELECT 1 FROM dorm_booking.booking_bundles WHERE room_id=ANY(CAST(:room_ids AS bigint[])))", **params):
            fail('Нельзя удалить комнату или общежитие с историей групповых заявок.', 409)
        if last_building:
            if scalar(db, "SELECT EXISTS(SELECT 1 FROM dorm_booking.quota_pools WHERE building_id=:building AND organization_id=:org)", **params):
                fail('В общежитии есть пулы. Удаление общежития заблокировано для сохранения их данных.', 409)
            if scalar(db, """SELECT EXISTS(SELECT 1 FROM dorm_booking.bookings bk
                JOIN dorm_booking.tariffs t ON t.id=bk.tariff_id
                WHERE t.building_id=:building AND t.organization_id=:org)""", **params):
                fail('В общежитии есть тарифы, связанные с историей бронирований.', 409)
            if scalar(db, "SELECT to_regclass('dorm_booking.documents') IS NOT NULL") and scalar(db, "SELECT EXISTS(SELECT 1 FROM dorm_booking.documents WHERE building_id=:building AND organization_id=:org)", **params):
                fail('К общежитию привязаны документы. Сначала перенесите или удалите их отдельно.', 409)

        # Only inventory-specific configuration is removed. Shared comfort
        # categories, tariffs of other buildings, users and bookings stay intact.
        for table in ('amenity_values', 'media_files', 'bed_tariff_links'):
            db.execute(text(f"DELETE FROM dorm_booking.{table} WHERE organization_id=:org AND bed_id=:bed"), params)
        db.execute(text("DELETE FROM dorm_booking.beds WHERE organization_id=:org AND id=:bed"), params)
        if room_ids:
            for table in ('amenity_values', 'media_files'):
                db.execute(text(f"DELETE FROM dorm_booking.{table} WHERE organization_id=:org AND room_id=ANY(CAST(:room_ids AS bigint[]))"), params)
            db.execute(text("DELETE FROM dorm_booking.rooms WHERE organization_id=:org AND id=ANY(CAST(:room_ids AS bigint[]))"), params)
        if last_building:
            db.execute(text("""DELETE FROM dorm_booking.amenity_values WHERE organization_id=:org AND (
                building_id=:building OR floor_id IN (SELECT id FROM dorm_booking.floors WHERE building_id=:building AND organization_id=:org)
                OR block_id IN (SELECT id FROM dorm_booking.blocks WHERE building_id=:building AND organization_id=:org))"""), params)
            db.execute(text("DELETE FROM dorm_booking.media_files WHERE organization_id=:org AND building_id=:building"), params)
            for table in ('tariffs', 'blocks', 'floors'):
                db.execute(text(f"DELETE FROM dorm_booking.{table} WHERE organization_id=:org AND building_id=:building"), params)
            db.execute(text("DELETE FROM dorm_booking.buildings WHERE organization_id=:org AND id=:building"), params)
        result = {'ok': True, 'deleted_bed_id': bed_id, 'deleted_room_ids': room_ids,
                  'deleted_building_id': bid if last_building else None}
        log(db, u, 'ONEC_BED_DELETED', 'beds', bed_id, 'Удаление койко-места из коннектора 1С', result)
        db.commit()
        return result
    except HTTPException:
        db.rollback()
        raise
    except IntegrityError as exc:
        db.rollback()
        # Additional installed FK constraints may protect other records.
        state = getattr(exc.orig, 'sqlstate', None) or getattr(exc.orig, 'pgcode', None)
        if state == '23503':
            fail('Удаление невозможно: объект связан с другими данными. Никакие изменения не сохранены.', 409)
        raise wrap_db_error(exc)
    except SQLAlchemyError as exc:
        db.rollback()
        state=getattr(exc.orig,'sqlstate',None) or getattr(exc.orig,'pgcode',None) or 'unknown'
        fail(f'Удаление не выполнено: ошибка базы данных (SQLSTATE {state}). Изменения отменены.',409)


# SPA fallback MUST come after every /api route.
@app.get('/', include_in_schema=False)
@app.get('/{page:path}', include_in_schema=False)
def spa(page: str = ''):
    if page.startswith(('api/', 'media/', 'assets/')):
        fail('Ресурс не найден', 404)
    entry = FRONTEND_DIST / 'index.html'
    if not entry.is_file():
        return {'message': 'Frontend React не собран. Запустите npm install и npm run dev в frontend/ (порт 5173).',
                'api_docs': '/docs'}
    return FileResponse(entry)



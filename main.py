"""SPbGU dorm booking - PostgreSQL-backed API, no preview or mocked records."""
from __future__ import annotations

import base64
import csv
import calendar
from datetime import date, datetime, time as datetime_time, timedelta
from decimal import Decimal, ROUND_HALF_UP
import hashlib
import hmac
import io
import json
import logging
import os
import re
from pathlib import Path
import secrets
import zipfile
from urllib.parse import urlsplit
from contextvars import ContextVar
from time import perf_counter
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

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / '.env')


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
    if (path == '/api/catalog' or path == '/api/quote' or path == '/api/admin/inventory' or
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
    if not path.startswith('/api/') or path in ('/api/catalog','/api/forecast','/api/quote',
            '/api/internal/onec/system-events/pull'):
        return False
    if request.method in ('POST','PUT','PATCH','DELETE'):
        return True
    if request.method != 'GET':
        return False
    if path.startswith('/api/admin/exports/') or path.endswith('/contract'):
        return True
    return bool(AUDIT_LOG_READS and getattr(request.state,'audit_actor',None)
        and path not in ('/api/health','/api/me','/api/workspace/pending-counts',
                         '/api/platform/logs','/api/admin/logs','/api/admin/partners'))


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
            'uq_booking_active_student_login':'У этого логина уже есть активное бронирование. Смена студенческого билета не создаёт новую возможность бронирования.',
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
        fail('Доступ к удалённой учётной записи отключён', 403)
    if u and u['status'] == 'BLOCKED':
        fail('Данный аккаунт заблокирован', 403)
    if not u or u['status'] != 'ACTIVE':
        fail('Доступ к аккаунту отключён', 403)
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
       (SELECT count(*) FROM dorm_booking.bookings WHERE organization_id=:org AND status='PENDING_ADMIN') AS bookings,
       (SELECT count(*) FROM dorm_booking.guest_accesses WHERE host_organization_id=:org AND status='WAITING_ADMIN') AS guest_approvals,
       (SELECT count(*) FROM dorm_booking.partner_invitations m
          JOIN dorm_booking.partner_applications pa ON pa.id=m.application_id
          JOIN dorm_booking.organizations o ON o.id=m.university_id
          JOIN dorm_booking.organizations h ON h.id=pa.host_organization_id
          WHERE m.university_id=:org AND m.status='PENDING' AND pa.status='APPROVED'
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
       LEFT JOIN dorm_booking.users a ON a.id=m.responded_by
       WHERE m.university_id=:org ORDER BY (m.status='PENDING') DESC,m.sent_at DESC,m.id DESC""",org=oid)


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
          WHERE m.id=:id AND m.university_id=:org AND m.status='PENDING' AND pa.status='APPROVED'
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
            education_level,study_form,group_name,benefit,status,selected_student_card,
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
    identity = getattr(request.state, 'auth_identity', {}) or {}
    session_id = identity.get('session_id')
    csrf_token = identity.get('csrf_token')
    if not session_id or not csrf_token:
        fail('Сессия устарела. Войдите снова.', 401)
    try:
        db.execute(text('SELECT pg_advisory_xact_lock(hashtext(:org),hashtext(:login))'),
                   {'org': str(u['organization_id']), 'login': str(u['login']).casefold()})
        db.execute(text('''SELECT id FROM dorm_booking.users
            WHERE organization_id=:org AND lower(login)=lower(:login)
              AND role='STUDENT' AND deleted_at IS NULL
            ORDER BY id FOR UPDATE'''),
            {'org': u['organization_id'], 'login': u['login']})
        target = row(db, '''SELECT * FROM dorm_booking.users WHERE id=:id
            AND organization_id=:org AND lower(login)=lower(:login)
            AND role='STUDENT' AND status='ACTIVE' AND deleted_at IS NULL''',
            id=body.student_user_id, org=u['organization_id'], login=u['login'])
        if not target:
            fail('Студенческий билет не найден или недоступен для этого логина', 404)
        db.execute(text('''UPDATE dorm_booking.users SET selected_student_card=FALSE
            WHERE organization_id=:org AND lower(login)=lower(:login)
              AND role='STUDENT' AND deleted_at IS NULL'''),
            {'org': u['organization_id'], 'login': u['login']})
        db.execute(text('''UPDATE dorm_booking.users SET selected_student_card=TRUE
            WHERE id=:id AND organization_id=:org AND lower(login)=lower(:login)
              AND role='STUDENT' AND deleted_at IS NULL'''),
            {'id': target['id'], 'org': u['organization_id'], 'login': u['login']})
        db.execute(text('''UPDATE dorm_booking.auth_sessions s SET revoked_at=now()
            FROM dorm_booking.users previous_user
            WHERE s.user_id=previous_user.id AND previous_user.organization_id=:org
              AND lower(previous_user.login)=lower(:login) AND previous_user.role='STUDENT'
              AND s.session_hash<>:hash AND s.revoked_at IS NULL AND s.expires_at>now()'''),
            {'org': u['organization_id'], 'login': u['login'], 'hash': session_token_hash(session_id)})
        moved = scalar(db, '''UPDATE dorm_booking.auth_sessions SET user_id=:target
            WHERE user_id=:current AND session_hash=:hash
              AND revoked_at IS NULL AND expires_at>now()
            RETURNING id''', target=target['id'], current=u['id'],
            hash=session_token_hash(session_id))
        if not moved:
            fail('Сессия завершена. Войдите снова.', 401)
        log(db, u, 'STUDENT_CARD_SELECTED', 'users', target['id'],
            'Выбран студенческий билет', {'previous_student_user_id': u['id']})
        db.commit()
        set_auth_cookies(response, target, session_id, csrf_token)
        request.state.audit_actor = {k: target.get(k) for k in ('id','login','role','organization_id')}
        request.state.audit_auth_context = 'signed_session'
        return {'ok': True, 'id': target['id']}
    except HTTPException:
        db.rollback()
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


@app.get('/api/account/booking-rules')
def my_booking_rules(db:Session=Depends(db_session),u:dict=Depends(current_user), building_id: Optional[int]=None):
    roles(u,'STUDENT','GUEST')
    host_org_id = partner_host_id(db, u, building_id) if building_id else None
    value=row(db,"""SELECT start_min_days,start_max_days,paid_max_months,guest_max_days,
        budget_requires_study_end,require_student_dormitory_assignment FROM dorm_booking.booking_rules
        WHERE organization_id=:org""",org=host_org_id or u['organization_id'])
    if not value:
        fail('Правила бронирования ещё не настроены',409)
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
    eligible = (start >= earliest and start >= access['starts']
                and actual_finish <= access['ends']
                and actual_finish <= start + timedelta(days=limit_days)
                and actual_finish > start)
    return start, actual_finish, eligible


def personal_view_period(db: Session, visitor: Optional[dict], start: Optional[date] = None,
                         finish: Optional[date] = None, *, host_org_id: Optional[int] = None) -> tuple[date, date, bool]:
    """Use a single authorized date interval across catalog, floors and rooms.

    The catalog accepts optional explicit dates; room and floor views use the
    same interval when supplied, otherwise derive it from the guest permission.
    """
    rules = None
    if visitor and visitor.get('role') in ('STUDENT', 'GUEST'):
        rules = row(db, """SELECT start_min_days,start_max_days,paid_max_months,guest_max_days,require_student_dormitory_assignment
                      FROM dorm_booking.booking_rules WHERE organization_id=:org""",
                    org=host_org_id or visitor['organization_id'])
    profile_ok = not (visitor and visitor.get('role') in ('STUDENT','GUEST')) or bool(
        visitor.get('gender') in ('MALE','FEMALE') and
        visitor.get('citizenship_category') in ('RUSSIAN','FOREIGN') and
        (visitor['role'] == 'GUEST' or
         (visitor.get('education_basis') in ('PAID','BUDGET') and visitor.get('study_status') == 'STUDYING')))
    if visitor and visitor.get('role') == 'GUEST':
        check_in, check_out, access_ok = guest_permitted_view_period(db, visitor, start, finish, rules)
        return check_in, check_out, bool(profile_ok and rules and access_ok)
    # A settlement prohibition applies only to the student's home organization.
    # Partner buildings are governed by the partner's booking rules and remain visible.
    if (visitor and visitor.get('role') == 'STUDENT'
            and (host_org_id is None or int(host_org_id) == int(visitor['organization_id']))
            and student_restriction(db, visitor)):
        profile_ok = False
    placement = student_settlement_policy(db, visitor, rules=rules) if visitor and visitor.get('role') == 'STUDENT' and not host_org_id else {'enabled': False}
    default_start = clock_date(db) + timedelta(days=int((rules or {}).get('start_min_days', 1)))
    if start is None and placement.get('enabled') and placement.get('start_date'):
        start = max(default_start, placement['start_date'])
    else:
        start = start or default_start
    if visitor and visitor.get('role') == 'STUDENT':
        if profile_ok and rules:
            try:
                finish, _ = booking_period_for_person(db, visitor, start, None, host_org_id=host_org_id) if host_org_id else booking_period_for_person(db, visitor, start, None)
            except HTTPException:
                profile_ok = False
                finish = start + timedelta(days=30)
        else:
            profile_ok = False
            finish = start + timedelta(days=30)
        if placement.get('enabled') and not student_settlement_period_allowed(placement, start, finish):
            profile_ok = False
        if host_org_id and rules and not default_start <= start <= clock_date(db) + timedelta(days=int(rules['start_max_days'])):
            profile_ok = False
    else:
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
    student_card_id: Optional[int] = Field(default=None, gt=0)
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
 (SELECT pa.organization_type FROM dorm_booking.partner_applications pa WHERE pa.host_organization_id=o.id) AS partner_type,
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
 AND (CAST(:organization_id AS BIGINT) IS NULL OR bu.organization_id=:organization_id OR (CAST(:partner_scope AS boolean) AND dorm_booking.partner_can_book(:organization_id,bu.organization_id)))
 AND (CAST(:city AS TEXT) IS NULL OR o.city=:city)
 AND (CAST(:guest_only AS BOOLEAN) = FALSE OR bu.allow_guests)
 AND (CAST(:building_id AS BIGINT) IS NULL OR bu.id=:building_id)
 AND (CAST(:district AS TEXT) IS NULL OR bu.district=:district)
 AND (CAST(:category_id AS BIGINT) IS NULL OR c.id=:category_id)
 AND (CAST(:capacity AS SMALLINT) IS NULL OR r.capacity=:capacity)
 AND (CAST(:min_capacity AS SMALLINT) IS NULL OR r.capacity >= :min_capacity)
 AND (CAST(:max_capacity AS SMALLINT) IS NULL OR r.capacity <= :max_capacity)
 AND (CAST(:gender AS varchar) IS NULL OR (
   COALESCE(b.gender_policy,'ANY') IN ('ANY',:gender)
   AND COALESCE(r.gender_policy,'ANY') IN ('ANY',:gender)
   AND COALESCE(f.gender_policy,'ANY') IN ('ANY',:gender)
   AND COALESCE(bl.gender_policy,'ANY') IN ('ANY',:gender)
   AND COALESCE(bu.gender_policy,'ANY') IN ('ANY',:gender)))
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
 AND NOT EXISTS(SELECT 1 FROM dorm_booking.bed_periods bp WHERE bp.bed_id=b.id
   AND (bp.status='ACTIVE' OR EXISTS (
     SELECT 1 FROM dorm_booking.bookings bk WHERE bk.bed_period_id=bp.id
       AND bk.status IN ('PENDING_ADMIN','CONFIRMED')))
   AND daterange(bp.check_in_date,bp.check_out_date,'[)')
   && daterange(CAST(:start AS date),CAST(:finish AS date),'[)'))
"""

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
 (SELECT count(*) FROM dorm_booking.quota_slots sl
  WHERE sl.pool_id=q.id AND sl.status='ACTIVE'
  AND NOT EXISTS(SELECT 1 FROM dorm_booking.quota_slot_periods qp
    WHERE qp.slot_id=sl.id AND qp.status='ACTIVE'
    AND daterange(qp.check_in_date,qp.check_out_date,'[)')
    && daterange(CAST(:start AS date),CAST(:finish AS date),'[)'))),
 CASE WHEN q.inventory_mode = 'PHYSICAL' THEN
  (SELECT count(*) FROM dorm_booking.quota_pool_beds member
   JOIN dorm_booking.beds linked ON linked.id=member.bed_id
   JOIN dorm_booking.rooms linked_room ON linked_room.id=linked.room_id AND linked_room.status='ACTIVE'
   JOIN dorm_booking.floors linked_floor ON linked_floor.id=linked_room.floor_id AND linked_floor.status='ACTIVE'
   LEFT JOIN dorm_booking.blocks linked_block ON linked_block.id=linked_room.block_id
   WHERE member.pool_id=q.id AND linked.status IN ('DRAFT','INACTIVE')
     AND (linked_block.id IS NULL OR linked_block.status='ACTIVE')
     AND (CAST(:gender AS varchar) IS NULL OR dorm_booking.bed_allowed_for_gender(linked.id,:gender))
     AND NOT EXISTS(SELECT 1 FROM dorm_booking.bed_periods blocked
       WHERE blocked.bed_id=linked.id AND blocked.status='ACTIVE'
         AND daterange(blocked.check_in_date,blocked.check_out_date,'[)')
           && daterange(CAST(:start AS date),CAST(:finish AS date),'[)')))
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
 AND (CAST(:organization_id AS BIGINT) IS NULL OR q.organization_id=:organization_id OR (CAST(:partner_scope AS boolean) AND dorm_booking.partner_can_book(:organization_id,q.organization_id)))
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


def context_user(request: Request, db: Session):
    if not isinstance(request, Request):
        return None
    try:
        return current_user(request, db)
    except HTTPException:
        return None


@app.post('/api/catalog')
def catalog(f: SearchFilters, request: Request, db: Session = Depends(db_session)):
    visitor = context_user(request, db)
    verify_catalog_student_card(visitor, f.student_card_id)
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
    start, finish, profile_ok = personal_view_period(db, visitor, f.check_in, f.check_out)
    if finish <= start:
        fail('Дата выезда должна быть позже заселения')
    if f.min_capacity and f.max_capacity and f.min_capacity > f.max_capacity:
        fail('Неверный диапазон вместимости', 422)
    occupant = (visitor.get('education_basis') if visitor and visitor['role'] == 'STUDENT' else 'GUEST' if visitor and visitor['role'] == 'GUEST' else None)
    # Staff see the unsegmented inventory. User-facing gender/citizenship
    # restrictions apply only to STUDENT/GUEST, never ORG_ADMIN/PLATFORM_ADMIN.
    gender = visitor.get('gender') if visitor and visitor['role'] in ('STUDENT','GUEST') else (f.gender if not visitor and f.gender in ('MALE','FEMALE') else None)
    is_guest = bool(visitor and visitor['role'] == 'GUEST')
    # Organization administrators must see ONLY their own university in both
    # the map and the counts, regardless of client-supplied city/org filters.
    if visitor and visitor['role'] == 'ORG_ADMIN':
        selected_org = visitor['organization_id']
        selected_city = None
    else:
        selected_org = visitor['organization_id'] if visitor and visitor['role'] in ('STUDENT', 'GUEST') else (None if f.city else f.organization_id)
        selected_city = None if visitor['role'] in ('STUDENT','GUEST') else f.city
    partner_scope = visitor['role'] in ('STUDENT','GUEST')
    args = dict(partner_scope=partner_scope,organization_id=selected_org, city=selected_city, guest_only=is_guest, district=f.district, building_id=f.building_id,
                category_id=f.category_id, capacity=f.capacity,
                min_capacity=f.min_capacity, max_capacity=f.max_capacity,
                gender=gender, min_price=f.min_price,
                max_price=f.max_price, occupant=occupant, citizenship=(visitor.get('citizenship_category') if visitor and visitor['role'] in ('STUDENT','GUEST') else None), start=start, finish=finish)
    restriction = student_restriction(db, visitor)
    placement = student_settlement_policy(db, visitor) if visitor and visitor.get('role') == 'STUDENT' else {'enabled': False}
    placement_period_ok = (not placement.get('enabled') or student_settlement_period_allowed(placement, start, finish))
    allowed_settlement_categories = set(placement.get('categories') or ())
    def collect_offer_rows(parameters):
        return rows(db, CATALOG_EXACT, **parameters) + [x for x in rows(db, CATALOG_QUOTA, **parameters) if x['free_quantity'] > 0]
    partner_periods = {}
    partner_hosts = rows(db, """SELECT DISTINCT pa.host_organization_id AS id
        FROM dorm_booking.partner_invitations m
        JOIN dorm_booking.partner_applications pa ON pa.id=m.application_id
        WHERE m.university_id=:org AND dorm_booking.partner_can_book(:org,pa.host_organization_id)
          AND pa.host_organization_id<>:org""", org=selected_org) if visitor and visitor.get('role') == 'STUDENT' else []

    def collect_partner_offers():
        partner_offers = []
        for host in partner_hosts:
            host_id = int(host['id'])
            partner_start, partner_finish, partner_ok = personal_view_period(
                db, visitor, f.check_in, f.check_out, host_org_id=host_id)
            partner_periods[host_id] = (partner_start, partner_finish)
            if partner_ok and scalar(db, 'SELECT dorm_booking.partner_can_book(:org,:host)',
                                     org=selected_org, host=host_id):
                partner_offers.extend(collect_offer_rows(dict(args, organization_id=host_id,
                    partner_scope=False, start=partner_start, finish=partner_finish)))
        return partner_offers

    if placement.get('enabled'):
        # Home inventory follows the selected card's assigned categories and period.
        # A login-wide violation suppresses only this organization's own inventory.
        offers = ([o for o in collect_offer_rows(dict(args, partner_scope=False))
                   if o.get('settlement_category') in allowed_settlement_categories]
                  if profile_ok and placement_period_ok and not restriction else [])
        # Partner inventory remains available under the partner's own rules,
        # including when the student is prohibited from the home university's dorms.
        offers.extend(collect_partner_offers())
    elif restriction:
        # Without the allocation policy, still expose partner offers to a student
        # whose home-organization settlement is prohibited.
        offers = collect_partner_offers()
    else:
        offers = collect_offer_rows(args) if profile_ok else []
    if f.mode in ('QUOTA', 'EXACT_BED'):
        offers = [o for o in offers if o['mode'] == f.mode]
    # Amenities are inherited from category, building, or room; require all selected definitions.
    if f.amenities:
        definitions = rows(db, """SELECT id,lower(code) AS code FROM dorm_booking.amenity_definitions
           WHERE lower(code)=ANY(:codes) AND is_active""", codes=[x.lower() for x in f.amenities])
        by_code = {x['code']:x['id'] for x in definitions}
        def has_amenity(offer, wanted):
            did = by_code.get(wanted.lower())
            if did is None:
                return False
            return scalar(db, """SELECT 1 FROM dorm_booking.amenity_values av
                WHERE av.amenity_id=:a AND av.is_present AND av.organization_id=:o
                  AND (av.building_id=:building OR av.comfort_category_id=:category OR
                       (CAST(:room AS BIGINT) IS NOT NULL AND av.room_id=:room)) LIMIT 1""",
                          a=did,o=offer['organization_id'], building=offer['building_id'],
                          category=offer['category_id'], room=offer.get('room_id')) == 1
        offers = [o for o in offers if all(has_amenity(o,a) for a in f.amenities)]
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
    # Show genuine published SPbGU buildings even before rooms/beds/tariffs are imported.
    # No synthetic availability: such buildings have free=0 and min_price=None.
    additional = []
    if restriction or not f.available_only:
        additional = rows(db,"""SELECT bu.id,bu.organization_id,bu.name,bu.address,bu.district,
          bu.latitude,bu.longitude,bu.description,bu.settlement_category, org.brand_primary_color AS organization_primary_color,
          org.brand_logo_url AS organization_logo_url,org.short_name AS organization_short_name,org.name AS organization_name,
          (SELECT pa.organization_type FROM dorm_booking.partner_applications pa WHERE pa.host_organization_id=org.id) AS partner_type FROM dorm_booking.buildings bu
          JOIN dorm_booking.organizations org ON org.id=bu.organization_id
          WHERE bu.status='ACTIVE' AND org.status='ACTIVE' AND org.platform_blocked_at IS NULL
          AND (CAST(:organization_id AS BIGINT) IS NULL OR bu.organization_id=:organization_id OR (CAST(:partner_scope AS boolean) AND dorm_booking.partner_can_book(:organization_id,bu.organization_id)))
          AND (CAST(:city AS TEXT) IS NULL OR org.city=:city)
          AND (CAST(:guest_only AS BOOLEAN) = FALSE OR bu.allow_guests)
          AND (CAST(:building_id AS BIGINT) IS NULL OR bu.id=:building_id)
          AND (CAST(:district AS TEXT) IS NULL OR bu.district=:district)
          ORDER BY bu.name""",partner_scope=partner_scope,organization_id=selected_org,city=selected_city,guest_only=is_guest,building_id=f.building_id,district=f.district)
        if placement.get('enabled') and not restriction:
            today = clock_date(db)
            additional = [b for b in additional if b['organization_id'] != selected_org or
                          (b.get('settlement_category') in allowed_settlement_categories and placement.get('start_date')
                           and placement.get('end_date') and placement['end_date'] >= max(today, placement['start_date']))]
    for b in additional:
        if (b['id'] not in buildings
                and (restriction or (f.category_id is None and f.capacity is None
                and f.min_capacity is None and f.max_capacity is None and not f.amenities))):
            buildings[b['id']] = dict(**b,free=0,min_price=None,offers=[],price_unit='MONTH')
    result = list(buildings.values())
    if placement.get('enabled'):
        for item in result:
            item['check_in'], item['check_out'] = ((start, finish) if item['organization_id'] == selected_org
                                                  else partner_periods.get(item['organization_id'], (start, finish)))
    # Real photographs only. Never substitute images of a different building.
    if result:
        photos = rows(db, """SELECT DISTINCT ON (building_id) building_id,relative_path
          FROM dorm_booking.media_files WHERE building_id=ANY(:ids)
          ORDER BY building_id,is_primary DESC,sort_order,id""", ids=[b['id'] for b in result])
        by_building = {p['building_id']:p['relative_path'] for p in photos}
        for item in result:
            path = by_building.get(item['id'])
            item['photo_url'] = media_location(path) if path else None
    if offers:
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
    result.sort(key=lambda b: (b['min_price'] if b['min_price'] is not None else float('inf')) if sort.startswith('price') else b['free'],reverse=sort.endswith('desc'))
    placement_message = None
    if placement.get('enabled') and not placement_period_ok:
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
            'student_card_id':visitor['id'] if visitor.get('role')=='STUDENT' else None,
            'placement_restriction':{'enabled':bool(placement.get('enabled') or restriction),
                'eligible':bool(placement_period_ok and not restriction),'message':placement_message,
                'settlement_blocked':bool(restriction)}}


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
          AND (CAST(:org AS BIGINT) IS NULL OR b.organization_id=:org OR (CAST(:partner_scope AS boolean) AND dorm_booking.partner_can_book(:org,b.organization_id)))
          AND (CAST(:city AS TEXT) IS NULL OR o.city=:city)
        ORDER BY o.short_name,b.name,b.id""", org=organization_id,city=city,partner_scope=partner_scope)
    # The public facet set includes only public information. Organizations
    # without buildings are still selectable through the public organizations list.
    if visitor and visitor.get('role') == 'STUDENT':
        placement = student_settlement_policy(db, visitor)
        if placement.get('enabled') and not student_restriction(db, visitor):
            allowed_categories = set(placement.get('categories') or ())
            visible_buildings = [b for b in visible_buildings if b['organization_id'] != visitor['organization_id'] or
                                 b.get('settlement_category') in allowed_categories]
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
               AND (CAST(:org AS BIGINT) IS NULL OR c.organization_id=:org OR (CAST(:partner_scope AS boolean) AND dorm_booking.partner_can_book(:org,c.organization_id)))
             ORDER BY c.name""", org=organization_id,partner_scope=partner_scope)
            if visitor is None or visitor.get('role') != 'STUDENT' or not placement.get('enabled')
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
    args = dict(partner_scope=visitor['role'] in ('STUDENT','GUEST'),org=scoped_org,city=scoped_city,district=f.district,category=f.category_id,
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
        AND (CAST(:org AS BIGINT) IS NULL OR bu.organization_id=:org OR (CAST(:partner_scope AS boolean) AND dorm_booking.partner_can_book(:org,bu.organization_id)))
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
        AND (CAST(:org AS BIGINT) IS NULL OR q.organization_id=:org OR (CAST(:partner_scope AS boolean) AND dorm_booking.partner_can_book(:org,q.organization_id)))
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
       (NOT CAST(:admin AS boolean) AND dorm_booking.partner_can_book(:org,b.organization_id)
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
        AND dorm_booking.partner_can_book(:org,b.organization_id)
        AND (NOT CAST(:guest AS boolean) OR b.allow_guests)""",id=building_id,org=user['organization_id'],guest=user['role']=='GUEST')
    if not allowed: fail('Предложение недоступно вашей организации',403)
    return int(building_id)


@app.get('/api/buildings/{building_id}')
def building_detail(building_id:int, request: Request, db: Session=Depends(db_session)):
    current_user(request, db)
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
    fs=rows(db,"""SELECT f.id,f.floor_number,f.name,f.gender_policy,f.status,
      (SELECT count(*) FROM dorm_booking.rooms r WHERE r.floor_id=f.id)::INTEGER AS rooms_count,
      (SELECT count(*) FROM dorm_booking.available_now_beds a WHERE a.floor_id=f.id)::INTEGER AS exact_free
      FROM dorm_booking.floors f WHERE f.building_id=:id ORDER BY floor_number""",id=building_id)
    media=rows(db,"""SELECT relative_path,original_filename FROM dorm_booking.media_files
            WHERE building_id=:id ORDER BY is_primary DESC,sort_order,id""",id=building_id)
    for image in media:
        image['relative_path']=media_location(image['relative_path'])
    amenities=rows(db, """SELECT a.id,a.name,a.code,av.quantity,a.unit
       FROM dorm_booking.amenity_values av
       JOIN dorm_booking.amenity_definitions a ON a.id=av.amenity_id
       WHERE av.building_id=:id AND av.is_present AND a.is_active ORDER BY a.name""", id=building_id)
    return {'has_exact_inventory':has_exact,'building':b,'floors':fs,'photos':media,'amenities':amenities}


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
        host_org_id=partner_host_id(db, visitor, building_id))
    gender = visitor.get('gender') if visitor and visitor['role'] in ('STUDENT','GUEST') else None
    category = ('GUEST' if visitor['role']=='GUEST' else visitor.get('education_basis')) if gender else None
    citizenship = visitor.get('citizenship_category') if gender else None
    args = dict(id=building_id, start=start, finish=finish, profile_ok=profile_ok,
                gender=gender, org=visitor['organization_id'] if gender else None,
                guest=bool(visitor and visitor['role']=='GUEST'),
                category=category, citizenship=citizenship)
    data = rows(db, """WITH room_stats AS (
        SELECT r.floor_id,r.comfort_category_id,
               count(*)::integer AS rooms_count,
               COALESCE(sum(r.capacity),0)::integer AS capacity
        FROM dorm_booking.rooms r WHERE r.status='ACTIVE'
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
        WHERE b.status='ACTIVE' AND o.status='ACTIVE' AND o.platform_blocked_at IS NULL
          AND (bl.id IS NULL OR bl.status='ACTIVE') AND CAST(:profile_ok AS boolean)
          AND (CAST(:gender AS varchar) IS NULL OR (
   COALESCE(b.gender_policy,'ANY') IN ('ANY',:gender)
   AND COALESCE(r.gender_policy,'ANY') IN ('ANY',:gender)
   AND COALESCE(f.gender_policy,'ANY') IN ('ANY',:gender)
   AND COALESCE(bl.gender_policy,'ANY') IN ('ANY',:gender)
   AND COALESCE(bu.gender_policy,'ANY') IN ('ANY',:gender)))
          AND (CAST(:org AS BIGINT) IS NULL OR dorm_booking.partner_can_book(:org,b.organization_id))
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
    start, finish, profile_ok = personal_view_period(db, visitor, check_in, check_out,
        host_org_id=partner_host_id(db, visitor, floor['building_id']))
    gender = visitor.get('gender') if visitor and visitor['role'] in ('STUDENT','GUEST') else None
    category = ('GUEST' if visitor['role']=='GUEST' else visitor.get('education_basis')) if gender else None
    citizenship = visitor.get('citizenship_category') if gender else None
    rs=rows(db,"""SELECT r.id,r.room_number,r.capacity,r.gender_policy,r.block_id,
         bl.name AS block_name,c.name AS category_name,c.id AS category_id,
         (SELECT count(*) FROM dorm_booking.beds bed
          JOIN dorm_booking.buildings bu ON bu.id=r.building_id AND bu.status='ACTIVE'
          JOIN dorm_booking.organizations o ON o.id=bu.organization_id
          WHERE bed.room_id=r.id AND bed.status='ACTIVE'
          AND (bl.id IS NULL OR bl.status='ACTIVE')
          AND o.status='ACTIVE' AND o.platform_blocked_at IS NULL
          AND CAST(:profile_ok AS boolean)
          AND (CAST(:gender AS varchar) IS NULL OR dorm_booking.bed_allowed_for_gender(bed.id,:gender))
          AND (CAST(:org AS BIGINT) IS NULL OR dorm_booking.partner_can_book(:org,bed.organization_id))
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
          AND NOT EXISTS(SELECT 1 FROM dorm_booking.bed_periods bp
            WHERE bp.bed_id=bed.id
              AND (bp.status='ACTIVE' OR EXISTS (
                 SELECT 1 FROM dorm_booking.bookings bk WHERE bk.bed_period_id=bp.id
                   AND bk.status IN ('PENDING_ADMIN','CONFIRMED')))
              AND daterange(bp.check_in_date,bp.check_out_date,'[)')
                  && daterange(CAST(:start AS date),CAST(:finish AS date),'[)'))
          )::INTEGER AS free,
         (SELECT count(*) FROM dorm_booking.beds b WHERE b.room_id=r.id)::INTEGER AS physical
         FROM dorm_booking.rooms r
         JOIN dorm_booking.floors f ON f.id=r.floor_id AND f.status='ACTIVE'
         LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id
         LEFT JOIN dorm_booking.comfort_categories c ON c.id=r.comfort_category_id
         WHERE r.floor_id=:id AND r.status='ACTIVE'
         ORDER BY r.room_number""",id=floor_id,start=start,finish=finish,
         gender=gender,org=visitor['organization_id'] if gender else None,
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
        bu.name AS building_name,bu.district,bu.address FROM dorm_booking.rooms r
        JOIN dorm_booking.floors f ON f.id=r.floor_id
        JOIN dorm_booking.buildings bu ON bu.id=r.building_id
        LEFT JOIN dorm_booking.comfort_categories c ON c.id=r.comfort_category_id WHERE r.id=:id""",id=room_id)
    if not room:
        fail('Комната не найдена',404)
    visitor = context_user(request, db)
    start, finish, profile_ok = personal_view_period(db, visitor, check_in, check_out,
        host_org_id=partner_host_id(db, visitor, room['building_id']))
    gender = visitor.get('gender') if visitor and visitor['role'] in ('STUDENT','GUEST') else None
    category = ('GUEST' if visitor['role']=='GUEST' else visitor.get('education_basis')) if gender else None
    citizenship = visitor.get('citizenship_category') if gender else None
    beds=rows(db,"""SELECT b.id,b.bed_number,b.status,b.gender_policy,
         COALESCE((SELECT json_agg(json_build_object('relative_path',m.relative_path,
                  'original_filename',m.original_filename) ORDER BY m.is_primary DESC,m.sort_order,m.id)
            FROM dorm_booking.media_files m WHERE m.organization_id=b.organization_id
              AND m.bed_id=b.id), '[]'::json) AS photos,
         EXISTS(SELECT 1 FROM dorm_booking.bed_periods bp WHERE bp.bed_id=b.id
             AND (bp.status='ACTIVE' OR EXISTS (
               SELECT 1 FROM dorm_booking.bookings bk WHERE bk.bed_period_id=bp.id
                 AND bk.status IN ('PENDING_ADMIN','CONFIRMED')))
             AND daterange(bp.check_in_date,bp.check_out_date,'[)')
               && daterange(CAST(:start AS date),CAST(:finish AS date),'[)')) AS occupied,
         dorm_booking.effective_bed_gender_policy(b.id) AS effective_gender_policy,
         (b.status='ACTIVE' AND CAST(:profile_ok AS boolean)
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
           AND (CAST(:org AS BIGINT) IS NULL OR dorm_booking.partner_can_book(:org,b.organization_id))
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
         FROM dorm_booking.beds b WHERE b.room_id=:id ORDER BY b.bed_number""",id=room_id,
         start=start,finish=finish,gender=gender,
         org=visitor['organization_id'] if gender else None,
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
) -> tuple[date, str]:
    """The student chooses ARRIVAL only; checkout is internal, not editable.

    The period is still mandatory for occupancy exclusion and tariff calculation.
    Budget: day after actual study end; paid: policy's maximum month count.
    Guests continue to explicitly specify checkout.
    """
    booking_rules = None
    placement = None
    if user['role'] == 'GUEST':
        if guest_check_out is None:
            fail('Укажите дату выезда гостя')
        finish, selection = guest_check_out, 'FIXED_DATES'
        validate_guest_booking_period(db, user, check_in, finish)
    elif user['role'] == 'STUDENT':
        if user.get('education_basis') == 'BUDGET':
            study_end = _as_date(user.get('study_end_date'))
            # A fixed home-university allocation is an authoritative finite stay,
            # not a request to live through the entire study programme.
            if not host_org_id:
                placement = student_settlement_policy(db, user)
            if not study_end:
                fixed_assignment = (placement and placement.get('enabled') and placement.get('categories')
                    and placement.get('start_date') and placement.get('end_date') and not placement.get('until_study_end'))
                if not fixed_assignment or budget_study_end_required(db, int(user['organization_id'])):
                    fail('У студента не указана дата окончания обучения. Обратитесь к администратору.', 409)
                finish, selection = placement['end_date'] + timedelta(days=1), 'FIXED_DATES'
            else:
                finish, selection = study_end + timedelta(days=1), 'STUDY_END'
        elif user.get('education_basis') == 'PAID':
            booking_rules = row(db, "SELECT paid_max_months,require_student_dormitory_assignment FROM dorm_booking.booking_rules WHERE organization_id=:org", org=host_org_id or user['organization_id'])
            if not booking_rules:
                fail('Для организации не настроены правила бронирования', 409)
            finish = add_calendar_months(check_in, int(booking_rules['paid_max_months']))
            selection = 'FIXED_DATES'
        else:
            fail('Не указана основа обучения студента', 409)
    else:
        fail('Оформление бронирования недоступно для этой роли', 403)

    if user['role'] == 'STUDENT' and not host_org_id:
        placement = placement if placement is not None else student_settlement_policy(db, user, rules=booking_rules)
        if placement.get('enabled'):
            if not placement.get('categories') or not placement.get('start_date') or not placement.get('end_date'):
                fail('Доступные общежития и период поселения для студента ещё не назначены. Обратитесь к администратору организации.', 409)
            if check_in < placement['start_date']:
                fail('Дата заезда раньше назначенной даты начала поселения.', 409)
            # The assigned settlement window is authoritative. It can shorten
            # the generic paid-stay limit or the student's study-end period.
            previous_finish = finish
            finish = min(finish, placement['end_date'] + timedelta(days=1))
            if placement.get('until_study_end') and finish == placement['end_date'] + timedelta(days=1):
                selection = 'STUDY_END'
            elif finish < previous_finish:
                selection = 'FIXED_DATES'

    if finish <= check_in:
        fail('Техническая дата завершения проживания должна быть позже даты прибытия', 409)
    return finish, selection


class BookingIn(BaseModel):
    student_card_id: Optional[int] = Field(default=None, gt=0)
    mode: str
    offer_id: int
    check_in: date
    check_out: Optional[date] = None  # Guests only; ignored for students
    until_study_end: bool = False  # Kept for compatibility with existing clients
    guest_access_id: Optional[int] = None


@app.post('/api/bookings')
def book(body: BookingIn, background_tasks: BackgroundTasks, db: Session=Depends(db_session),u:dict=Depends(current_user)):
    roles(u,'STUDENT','GUEST')
    verify_catalog_student_card(u, getattr(body, 'student_card_id', None))
    require_student_booking_permission(db, u, lock=True)
    if body.mode not in ('EXACT_BED','QUOTA'):
        fail('Неверный способ бронирования')
    if u['role'] == 'STUDENT' and scalar(db, """SELECT EXISTS(
        SELECT 1 FROM dorm_booking.bookings bk JOIN dorm_booking.users owner ON owner.id=bk.person_user_id
        WHERE owner.organization_id=:org AND lower(owner.login)=lower(:login) AND owner.role='STUDENT'
          AND bk.status IN ('PENDING_ADMIN','CONFIRMED'))""",
        org=u['organization_id'], login=u['login']):
        fail('У этого логина уже есть активное бронирование. Смена студенческого билета не создаёт новую возможность бронирования.', 409)
    booking_building_id = require_guest_offer(db, u, body.mode, body.offer_id)
    host_org_id = partner_host_id(db, u, booking_building_id)
    finish, selection = (booking_period_for_person(db, u, body.check_in, body.check_out, host_org_id=host_org_id)
                         if host_org_id else booking_period_for_person(db, u, body.check_in, body.check_out))
    guest_id = None
    if u['role'] == 'GUEST':
        guest_id = validate_guest_booking_period(db, u, body.check_in, finish, body.guest_access_id)
    if u.get('role') == 'STUDENT':
        enforce_student_settlement_eligibility(db, u, booking_building_id, body.check_in, finish)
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
    previous_bed_status = None
    if bed_id:
        before = _onec_bed_registry_row(db, int(booking_org_id), bed_id)
        previous_bed_status = before.get('occupancy_status') if before else None
    auto_confirm = bool(u.get('role') == 'STUDENT' and
                        student_dormitory_assignment_required(db, int(u['organization_id'])))
    try:
        bid=scalar(db,f"SELECT dorm_booking.{func}(:offer,:user,:start,:finish,:selection,:guest)",
                   offer=body.offer_id,user=u['id'],start=body.check_in,finish=finish,
                   selection=selection,guest=guest_id)
        if auto_confirm:
            db.execute(text("""UPDATE dorm_booking.bookings
                SET status='CONFIRMED',auto_confirmed=true,admin_confirmed_at=now(),admin_confirmed_by=NULL
                WHERE id=:id AND status='PENDING_ADMIN'"""), {'id': bid})
        log(db,u,'BOOKING_CREATED','bookings',bid,
            'Бронирование подтверждено автоматически' if auto_confirm else f'Заявка {body.mode}',
            {'check_in':str(body.check_in),'check_out':str(finish),'auto_confirmed':auto_confirm})
        after = _onec_bed_registry_row(db, int(booking_org_id), bed_id) if bed_id else None
        event = {
            'event_id': str(uuid.uuid4()), 'organization_id': int(booking_org_id),
            'source_method': 'POST', 'source_path': '/api/bookings', 'source_status_code': 200,
            'event_type': 'BOOKING_CREATED', 'booking_id': int(bid), 'booking_mode': body.mode,
            'bed_id': bed_id, 'pool_id': pool_id,
            'previous_occupancy_status': previous_bed_status or ('SLOT_FREE' if pool_id else None),
            'occupancy_status': (after.get('occupancy_status') if after else ('SLOT_RESERVED' if pool_id else None)),
            'check_in_date': body.check_in.isoformat(), 'check_out_date': finish.isoformat(),
            'summary': (f'Пользователь создал заявку №{bid}' + (f' · место {bed_id}' if bed_id else f' · пул {pool_id}') + f' · {body.check_in.isoformat()} — {finish.isoformat()}'),
        }
        _store_onec_system_event(db, event)
        db.commit()
        _schedule_onec_system_event(background_tasks, event)
        return {'id':bid,'status':'CONFIRMED' if auto_confirm else 'PENDING_ADMIN',
                'auto_confirmed':auto_confirm,
                'message':'Бронирование подтверждено автоматически' if auto_confirm else 'Заявка отправлена администратору'}
    except SQLAlchemyError as e:
        db.rollback()
        raise wrap_db_error(e)


BOOKINGS_QUERY="""
 SELECT bk.id,bk.organization_id,bk.booking_mode,bk.person_user_id,
 CASE WHEN bk.status='CANCELLED' AND bk.cancelled_by_user_id IS NOT NULL
      THEN 'CANCELLED_BY_ADMIN' ELSE bk.status END AS status,
 bk.cancel_reason,bk.cancelled_by_user_id,
 bk.booking_amount,bk.tariff_amount_snapshot AS monthly_tariff_snapshot,bk.created_at,bk.admin_confirmed_at,bk.auto_confirmed,
 bk.student_user_id,bk.guest_access_id,bk.tariff_id, home.short_name AS person_organization_name,
 pool.inventory_mode AS pool_inventory_mode,
 (SELECT count(*) FROM dorm_booking.quota_pool_beds member WHERE member.pool_id=pool.id)::INTEGER AS pool_linked_beds,
 COALESCE(bp.check_in_date,qp.check_in_date) AS check_in,
 COALESCE(bp.check_out_date,qp.check_out_date) AS check_out,
 bp.bed_id, b.bed_number,r.room_number,f.floor_number, bu.name AS building_name,
 bu.id AS building_id,bu.address, c.id AS category_id, c.name AS category_name, concat_ws(' ',u.last_name,u.first_name,u.middle_name) AS full_name,u.gender,u.education_basis,u.login AS person_login
 FROM dorm_booking.bookings bk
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
"""


def accommodation_images(db, org_id, category_id, bed_id=None):
    # Media has exactly one target; quota pools share category images.
    images=rows(db,"""SELECT relative_path,original_filename FROM dorm_booking.media_files
        WHERE organization_id=:org AND (bed_id=CAST(:bed AS bigint) OR comfort_category_id=:category)
        ORDER BY CASE WHEN bed_id IS NOT NULL THEN 0 ELSE 1 END,is_primary DESC,sort_order,id""",
        org=org_id,category=category_id,bed=bed_id)
    for image in images:
        image['relative_path']=media_location(image['relative_path'])
    return images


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
            if booking.get('status') == 'CONFIRMED' and booking.get('auto_confirmed') and confirmed_at:
                booking['self_cancel_until'] = confirmed_at + timedelta(hours=24)
                booking['self_cancel_server_now'] = server_now
    # Batch media lookup: no per-booking queries, and never use another organization's photos.
    if bookings:
        images=rows(db,"""SELECT organization_id,bed_id,comfort_category_id,relative_path,original_filename
          FROM dorm_booking.media_files WHERE organization_id=ANY(:orgs)
          AND (bed_id=ANY(CAST(:beds AS bigint[])) OR comfort_category_id=ANY(CAST(:categories AS bigint[])))
          ORDER BY CASE WHEN bed_id IS NOT NULL THEN 0 ELSE 1 END,is_primary DESC,sort_order,id""",
          orgs=list({b['organization_id'] for b in bookings}),beds=list({b['bed_id'] for b in bookings if b['bed_id'] is not None}),
          categories=list({b['category_id'] for b in bookings}))
        for b in bookings:
            matched=[m for m in images if m['organization_id']==b['organization_id'] and
                     ((m['bed_id'] is not None and m['bed_id']==b['bed_id']) or m['comfort_category_id']==b['category_id'])]
            b['photo_url']=media_location(matched[0]['relative_path']) if matched else None
    return bookings


@app.post('/api/bookings/{booking_id}/cancel')
def student_cancel(booking_id:int,background_tasks:BackgroundTasks,db:Session=Depends(db_session),u:dict=Depends(current_user)):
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
            booking_context = row(db, """SELECT bk.id,bk.organization_id,bk.booking_mode,bk.status,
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
        bed_id = int(booking_context['bed_id']) if booking_context.get('bed_id') else None
        pool_id = int(booking_context['pool_id']) if booking_context.get('pool_id') else None
        previous_bed_status = None
        if bed_id:
            before = _onec_bed_registry_row(db, int(booking_context['organization_id']), bed_id)
            previous_bed_status = before.get('occupancy_status') if before else None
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
            'summary': f'Пользователь отменил заявку №{booking_id}' + (f' · место {bed_id}' if bed_id else f' · пул {pool_id}') + (f' · {str(booking_context["check_in_date"])[:10]} — {str(booking_context["check_out_date"])[:10]}' if booking_context.get('check_in_date') and booking_context.get('check_out_date') else ''),
        }
        _store_onec_system_event(db, event)
        db.commit()
        _schedule_onec_system_event(background_tasks, event)
        return {'ok':True}
    except HTTPException:
        db.rollback()
        raise
    except SQLAlchemyError as e:
        db.rollback()
        raise wrap_db_error(e)


def org_admin(u):
    roles(u,'ORG_ADMIN')
    return u['organization_id']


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


@app.get('/api/admin/dashboard')
def admin_dashboard(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    return {
      'stats':row(db,"""SELECT
      (SELECT count(*) FROM dorm_booking.buildings WHERE organization_id=:org)::INTEGER AS buildings,
      (SELECT count(*) FROM dorm_booking.beds WHERE organization_id=:org AND status<>'ARCHIVED')::INTEGER AS beds,
      (SELECT count(*) FROM dorm_booking.beds WHERE organization_id=:org AND status='ACTIVE')::INTEGER AS published,
      (SELECT count(*) FROM dorm_booking.available_now_beds WHERE organization_id=:org)::INTEGER AS free_exact,
      (SELECT coalesce(sum(currently_free_quantity),0) FROM dorm_booking.available_now_quota_pools WHERE organization_id=:org)::INTEGER AS free_quota,
      (SELECT count(*) FROM dorm_booking.bookings WHERE organization_id=:org AND status='PENDING_ADMIN')::INTEGER AS pending,
      (SELECT count(*) FROM dorm_booking.bookings WHERE organization_id=:org AND status='CONFIRMED')::INTEGER AS confirmed,
      (SELECT count(*) FROM dorm_booking.quota_pools WHERE organization_id=:org AND status='ACTIVE')::INTEGER AS quota_pools,
      (SELECT count(*) FROM dorm_booking.guest_accesses WHERE host_organization_id=:org
         AND status IN ('WAITING_STUDENT','WAITING_ADMIN'))::INTEGER AS guest_requests""",org=oid),
      'buildings':rows(db,"""SELECT b.id,b.name,o.city AS city,b.address,b.district,b.status,b.allow_guests,b.building_layout,b.settlement_category,
      (SELECT count(*)::integer FROM dorm_booking.beds bed
        JOIN dorm_booking.rooms room ON room.id=bed.room_id
        WHERE room.building_id=b.id AND bed.status<>'ARCHIVED') AS total_beds,
      (SELECT count(*)::integer FROM dorm_booking.beds bed
        JOIN dorm_booking.rooms room ON room.id=bed.room_id
        WHERE room.building_id=b.id AND bed.status='ACTIVE') AS published_beds,
      (SELECT count(*)::integer FROM dorm_booking.beds bed
        JOIN dorm_booking.rooms room ON room.id=bed.room_id
        WHERE room.building_id=b.id AND EXISTS (
          SELECT 1 FROM dorm_booking.bed_periods bp
          WHERE bp.bed_id=bed.id AND bp.status='ACTIVE'
            AND bp.check_in_date<=(now() AT TIME ZONE 'Europe/Moscow')::date AND bp.check_out_date>CURRENT_DATE)) AS occupied_beds,
      (SELECT count(*)::integer FROM dorm_booking.available_now_beds a
        WHERE a.building_id=b.id) AS free_beds,
      (SELECT count(*)::integer FROM dorm_booking.quota_pools pool
        WHERE pool.building_id=b.id AND pool.status='ACTIVE') AS active_pools,
      (SELECT CASE WHEN m.relative_path LIKE '/media/%' OR m.relative_path LIKE '/api/media/s3/%' THEN m.relative_path
              ELSE '/media/' || ltrim(m.relative_path,'/') END
       FROM dorm_booking.media_files m WHERE m.building_id=b.id
       ORDER BY m.is_primary DESC,m.sort_order,m.id LIMIT 1) AS photo_url
      FROM dorm_booking.buildings b
      JOIN dorm_booking.organizations o ON o.id=b.organization_id
      WHERE b.organization_id=:o ORDER BY b.id""",o=oid)
    }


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
    return rows(db, """SELECT bl.id,bl.code,bl.name,bl.gender_policy,bl.floor_id,bl.building_id,bl.status,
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
    result = rows(db, '''SELECT id,room_number,capacity,status,block_id,gender_policy,
        comfort_category_id FROM dorm_booking.rooms
        WHERE floor_id=:floor AND organization_id=:org
        ORDER BY room_number,id''', floor=floor_id, org=org_id)
    return {'rooms':result}


@app.get('/api/admin/rooms/list')
def admin_room_list(db: Session = Depends(db_session),
                    u: dict = Depends(current_user)):
    org_id = org_admin(u)
    return rows(db, '''SELECT r.id,r.room_number,r.capacity,r.status,r.block_id,r.floor_id,r.building_id,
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
            AND bp.check_in_date<={BED_OCCUPANCY_TODAY_SQL} THEN 1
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
        WHEN EXISTS (SELECT 1 FROM dorm_booking.quota_pool_beds pb
            WHERE pb.bed_id=b.id AND pb.organization_id=b.organization_id) THEN 'POOL'
        ELSE 'FREE' END
END END"""


# Aggregate periods and tariff links once per organization, rather than evaluating
# correlated subqueries for every bed. Keep all date/status semantics of the export.
INVENTORY_PHYSICAL_SQL = f"""WITH period_state AS (
    SELECT bp.bed_id,
      MIN(CASE
        WHEN bp.period_type='EXISTING_OCCUPANCY' AND bp.check_in_date<={BED_OCCUPANCY_TODAY_SQL} THEN 1
        WHEN bp.period_type='BOOKING' AND bk.status='CONFIRMED'
            AND bp.check_in_date<={BED_OCCUPANCY_TODAY_SQL} THEN 1
        WHEN bp.period_type='MAINTENANCE' AND bp.check_in_date<={BED_OCCUPANCY_TODAY_SQL} THEN 2
        WHEN bp.period_type='BOOKING' AND bk.status='PENDING_ADMIN' THEN 3
        WHEN bp.period_type='BOOKING' AND bk.status='CONFIRMED' THEN 4
        WHEN bp.period_type='EXISTING_OCCUPANCY' THEN 4
        WHEN bp.period_type='BOOKING' AND bk.id IS NULL THEN 2
        ELSE NULL END) AS priority,
      COUNT(*) FILTER (WHERE bp.check_in_date<={BED_OCCUPANCY_TODAY_SQL})>0 AS occupied,
      TRUE AS future_occupied
    FROM dorm_booking.bed_periods bp
    LEFT JOIN dorm_booking.bookings bk ON bk.bed_period_id=bp.id
      AND bk.organization_id=bp.organization_id
    WHERE bp.organization_id=:o AND bp.status='ACTIVE'
      AND bp.check_out_date>{BED_OCCUPANCY_TODAY_SQL}
    GROUP BY bp.bed_id
), tariff_state AS (
    SELECT link.bed_id,
      jsonb_agg(jsonb_build_object('id',lt.id,'tariff_number',lt.tariff_number,
        'amount',lt.amount,'billing_unit',lt.billing_unit,
        'occupant_category',lt.occupant_category,'citizenship_category',lt.citizenship_category,
        'season_id',lt.season_id,'status',lt.status) ORDER BY lt.tariff_number) AS tariff_links,
      COUNT(*) FILTER (WHERE lt.status='ACTIVE')>0 AS has_active_tariff
    FROM dorm_booking.bed_tariff_links link
    JOIN dorm_booking.tariffs lt ON lt.id=link.tariff_id AND lt.organization_id=link.organization_id
    WHERE link.organization_id=:o
    GROUP BY link.bed_id
)
SELECT b.id,b.bed_number,b.status,b.gender_policy AS bed_gender_policy,
    b.tariff_id, COALESCE(ts.tariff_links,'[]'::jsonb) AS tariff_links,
    t.tariff_number,t.amount AS tariff_amount,t.billing_unit AS tariff_unit,
    t.occupant_category AS tariff_occupant_category,
    t.citizenship_category AS tariff_citizenship_category,t.season_id AS tariff_season_id,
    t.status AS tariff_status,r.room_number,r.id AS room_id,
    r.capacity,r.status AS room_status,r.comfort_category_id,
    r.block_id,bl.name AS block_name,
    f.status AS floor_status,bu.status AS building_status,bl.status AS block_status,
    CASE WHEN 'MALE' IN (b.gender_policy,r.gender_policy,bl.gender_policy,f.gender_policy,bu.gender_policy)
          AND 'FEMALE' IN (b.gender_policy,r.gender_policy,bl.gender_policy,f.gender_policy,bu.gender_policy)
         THEN 'CONFLICT'
         WHEN 'MALE' IN (b.gender_policy,r.gender_policy,bl.gender_policy,f.gender_policy,bu.gender_policy) THEN 'MALE'
         WHEN 'FEMALE' IN (b.gender_policy,r.gender_policy,bl.gender_policy,f.gender_policy,bu.gender_policy) THEN 'FEMALE'
         ELSE 'ANY' END AS effective_gender_policy,
    pb.pool_id,f.floor_number,bu.name AS building_name,bu.id AS building_id,c.name AS category_name,
    b.gender_policy AS gender_policy,
    CASE WHEN b.status='ARCHIVED' THEN 'ARCHIVED' ELSE CASE COALESCE(ps.priority,5)
      WHEN 1 THEN 'OCCUPIED' WHEN 2 THEN 'UNAVAILABLE'
      WHEN 3 THEN 'APPLICATION' WHEN 4 THEN 'RESERVED'
      ELSE CASE WHEN pb.bed_id IS NOT NULL THEN 'POOL'
        ELSE 'FREE' END
    END END AS occupancy_status,
    COALESCE(ps.occupied,FALSE) AS occupied,
    COALESCE(ps.future_occupied,FALSE) AS future_occupied
FROM dorm_booking.beds b JOIN dorm_booking.rooms r ON r.id=b.room_id
JOIN dorm_booking.buildings bu ON bu.id=r.building_id
JOIN dorm_booking.floors f ON f.id=r.floor_id
LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id
LEFT JOIN dorm_booking.comfort_categories c ON c.id=r.comfort_category_id
LEFT JOIN dorm_booking.tariffs t ON t.id=b.tariff_id AND t.organization_id=b.organization_id
LEFT JOIN period_state ps ON ps.bed_id=b.id
LEFT JOIN tariff_state ts ON ts.bed_id=b.id
LEFT JOIN dorm_booking.quota_pool_beds pb ON pb.bed_id=b.id AND pb.organization_id=b.organization_id
WHERE b.organization_id=:o ORDER BY bu.name,f.floor_number,r.room_number,b.bed_number"""


def _onec_bed_registry_row(db: Session, organization_id: int, bed_id: int):
    query = INVENTORY_PHYSICAL_SQL.replace(
        'WHERE b.organization_id=:o ORDER BY',
        'WHERE b.organization_id=:o AND b.id=:bed ORDER BY',
    )
    return row(db, query, o=organization_id, bed=bed_id)


def _onec_booking_context(db: Session, booking_id: int, organization_id: int):
    return row(db, """SELECT bk.id,bk.organization_id,bk.booking_mode,bk.status,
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
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            last_error = type(exc).__name__
        if attempt < 3:
            time.sleep(0.2 * attempt)
    logger.warning('1C event delivery failed after 3 attempts (event_id=%s): %s', event.get('event_id'), last_error)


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
    physical=rows(db, INVENTORY_PHYSICAL_SQL, o=oid)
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
       (SELECT count(DISTINCT s.id) FROM dorm_booking.quota_slots s
          JOIN dorm_booking.quota_slot_periods sp ON sp.slot_id=s.id
          JOIN dorm_booking.bookings bk ON bk.quota_slot_period_id=sp.id
          WHERE s.pool_id=p.id AND s.status='ACTIVE' AND sp.status='ACTIVE'
            AND sp.check_out_date>(now() AT TIME ZONE 'Europe/Moscow')::date
            AND bk.status IN ('PENDING_ADMIN','CONFIRMED'))::INTEGER AS booked_slots
       FROM dorm_booking.quota_pools p JOIN dorm_booking.buildings bu ON bu.id=p.building_id
       JOIN dorm_booking.comfort_categories c ON c.id=p.comfort_category_id
       WHERE p.organization_id=:o AND p.deleted_at IS NULL ORDER BY p.id DESC""",o=oid)
    readiness_results=rows(db, """SELECT
        EXISTS(SELECT 1 FROM dorm_booking.booking_rules br WHERE br.organization_id=:o) AS has_booking_rules,
        EXISTS(SELECT 1 FROM dorm_booking.booking_fee_policies fp WHERE fp.organization_id=:o) AS has_booking_fee_policy
        """,o=oid)
    readiness=readiness_results[0] if readiness_results else {'has_booking_rules':False,'has_booking_fee_policy':False}
    return {'beds':physical,'quotas':quotas,'tariff_options':options,'catalog_readiness':readiness}


@app.get('/api/admin/bookings')
def admin_bookings(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    return rows(db,BOOKINGS_QUERY+' WHERE bk.organization_id=:oid ORDER BY bk.created_at DESC',oid=org_admin(u))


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
                fail('Восстанавливать можно только архивированные места', 409)
            if body.action == 'ARCHIVE' and pending:
                pending_ids = [bed['id'] for bed in pending]
                blocked = rows(db, """SELECT b.id FROM dorm_booking.beds b
                    WHERE b.organization_id=:org AND b.id=ANY(:ids) AND (
                      EXISTS (SELECT 1 FROM dorm_booking.quota_pool_beds pb WHERE pb.bed_id=b.id)
                      OR EXISTS (SELECT 1 FROM dorm_booking.bed_periods bp WHERE bp.bed_id=b.id
                        AND bp.status='ACTIVE' AND bp.check_out_date>(now() AT TIME ZONE 'Europe/Moscow')::date))""",
                    org=oid, ids=pending_ids)
                if blocked:
                    fail('Нельзя архивировать места с действующим или будущим периодом либо привязкой к пулу. ID: ' + ', '.join(str(b['id']) for b in blocked), 409)
            if pending:
                db.execute(text('UPDATE dorm_booking.beds SET status=:status WHERE organization_id=:org AND id=ANY(:ids)'),
                    {'status':target_status,'org':oid,'ids':[bed['id'] for bed in pending]})
            log(db,u,'BEDS_ARCHIVED' if body.action=='ARCHIVE' else 'BEDS_RESTORED','beds',None,
                details={'ids':ids,'changed':len(pending),'action':body.action})
            db.commit()
            return {'ok':True,'count':len(pending),'unchanged':len(ids)-len(pending),'status':'APPLIED'}
        if any(bed['status']=='ARCHIVED' for bed in beds_to_update):
            fail('Сначала восстановите архивированные места в свободные неопубликованные',409)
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
                  AND r.id = ANY(:room_ids)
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
        db.commit()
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
    oid=org_admin(u)
    bid=row(db,'SELECT id FROM dorm_booking.buildings WHERE id=:id AND organization_id=:o',id=body.building_id,o=oid)
    if not bid:
        fail('Здание не найдено',404)
    try:
        fid=scalar(db,"""INSERT INTO dorm_booking.floors(organization_id,building_id,floor_number,gender_policy)
            VALUES(:o,:b,:n,:g) RETURNING id""",o=oid,b=body.building_id,n=body.floor_number,g=body.gender_policy)
        log(db,u,'FLOOR_CREATED','floors',fid)
        db.commit()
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
        db.commit()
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
        db.execute(text('''UPDATE dorm_booking.floors SET name=:name,gender_policy=:gender,status=:status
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
        db.execute(text('UPDATE dorm_booking.blocks SET name=:name,gender_policy=:gender WHERE id=:id'),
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
          comfort_category_id=:category,gender_policy=:gender,block_id=:block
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


@app.post('/api/admin/beds')
def add_bed(body:NewBed,db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    if not row(db,'SELECT 1 FROM dorm_booking.rooms WHERE id=:id AND organization_id=:o',id=body.room_id,o=oid):
        fail('Комната не найдена',404)
    number=(body.bed_number or '').strip()
    if len(number)>64:
        fail('Номер койко-места не может быть длиннее 64 символов',422)
    try:
        bid=scalar(db,"""INSERT INTO dorm_booking.beds(organization_id,room_id,bed_number)
           VALUES(:o,:r,:number) RETURNING id""",o=oid,r=body.room_id,number=number or None)
        log(db,u,'BED_CREATED','beds',bid)
        db.commit()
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
    room_data = row(db, """SELECT building_id,comfort_category_id,capacity
        FROM dorm_booking.rooms WHERE id=:id""",id=bed['room_id'])
    ids = body.tariff_ids if body.tariff_ids is not None else ([body.tariff_id] if body.tariff_id else [])
    # Allow clearing the selection to return the bed to a non-bookable state.
    if ids:
        ids=validate_assigned_tariffs(db,org_id,room_data['building_id'],
             room_data['comfort_category_id'],room_data['capacity'],ids)
    try:
        db.execute(text('''UPDATE dorm_booking.beds SET bed_number=:number,
             gender_policy=:gender, tariff_id=:tariff WHERE id=:id AND organization_id=:org'''),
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
                    compare_field('gender_policy', 'Ограничение по полу', excel_gender or 'ANY',
                                  existing_bed.get('effective_gender_policy') or 'ANY')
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
            new_beds[(room_ref, bed_number.casefold())] = {
                'bed_number': bed_number, 'gender_policy': gender,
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

    buildings = rows(db, """SELECT id,code,name,building_layout FROM dorm_booking.buildings
        WHERE organization_id=:o""", o=oid)
    floors = rows(db, """SELECT id,building_id,floor_number,status FROM dorm_booking.floors
        WHERE organization_id=:o""", o=oid)
    blocks = rows(db, """SELECT id,building_id,floor_id,name,code,status FROM dorm_booking.blocks
        WHERE organization_id=:o""", o=oid)
    categories = rows(db, """SELECT id,name,is_active FROM dorm_booking.comfort_categories
        WHERE organization_id=:o""", o=oid)
    rooms = rows(db, """SELECT id,building_id,floor_id,block_id,room_number,capacity,
        comfort_category_id FROM dorm_booking.rooms WHERE organization_id=:o""", o=oid)
    existing_rooms = {int(item['id']): item for item in rooms}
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
    items = rows(db, INVENTORY_PHYSICAL_SQL, o=org_id)
    return {
        'organization': organization,
        'beds': [{
            'id': item['id'], 'building_id': item['building_id'],
            'building_name': item['building_name'], 'floor_number': item['floor_number'],
            'block_name': item.get('block_name'), 'room_id': item['room_id'],
            'room_number': item['room_number'], 'bed_number': item['bed_number'],
            'publication_status': item['status'], 'occupancy_status': item['occupancy_status'],
            'pool_id': item.get('pool_id'),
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
            'has_more': len(items)>200}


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
                && daterange(CAST(:start AS date),CAST(:finish AS date),'[)')) AS occupied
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
        AND NOT EXISTS(SELECT 1 FROM dorm_booking.bed_periods bp WHERE bp.bed_id=b.id AND bp.status='ACTIVE'
           AND daterange(bp.check_in_date,bp.check_out_date,'[)') && daterange(:start,:finish,'[)'))
       ORDER BY f.floor_number,r.room_number,b.bed_number""",
       booking=booking_id,org=oid,pool=bk['pool_id'],building=bk['building_id'],cat=bk['comfort_category_id'],cap=bk['room_capacity'],
       start=bk['check_in_date'],finish=bk['check_out_date'])


class AdminBookingAction(BaseModel):
    reason: Optional[str] = Field(default=None, max_length=1000)


@app.post('/api/admin/bookings/{bid}/{action}')
def admin_booking_action(bid: int, action: str,
                         body: AdminBookingAction,
                         background_tasks: BackgroundTasks,
                         db: Session = Depends(db_session),
                         u: dict = Depends(current_user)):
    oid=org_admin(u)
    bk=row(db,'SELECT id,organization_id FROM dorm_booking.bookings WHERE id=:id',id=bid)
    if not bk or bk['organization_id']!=oid:
        fail('Заявка не найдена',404)
    names={'confirm':'confirm_booking_admin','cancel':'cancel_booking_by_admin','no_show':'mark_booking_no_show'}
    if action not in names:
        fail('Неизвестное действие')
    reason = (body.reason or '').strip()
    if action == 'cancel' and not reason:
        fail('Укажите причину отмены', 422)
    booking_context = _onec_booking_context(db, bid, oid)
    if not booking_context:
        fail('Заявка не найдена',404)
    bed_id = int(booking_context['bed_id']) if booking_context.get('bed_id') else None
    pool_id = int(booking_context['pool_id']) if booking_context.get('pool_id') else None
    previous_bed_status = None
    if bed_id:
        before = _onec_bed_registry_row(db, oid, bed_id)
        previous_bed_status = before.get('occupancy_status') if before else None
    try:
        scalar(db, f'SELECT dorm_booking.{names[action]}(:id,:actor)', id=bid, actor=u['id'])
        if action == 'cancel':
            # Existing DDL function sets CANCELLED and releases the reserved bed.
            # The author and reason distinguish an administrative cancellation.
            db.execute(text('''UPDATE dorm_booking.bookings
                SET cancel_reason=:reason, cancelled_by_user_id=:actor
                WHERE id=:id AND organization_id=:org AND status='CANCELLED' '''),
                {'reason': reason, 'actor': u['id'], 'id': bid, 'org': oid})
        log(db,u,'BOOKING_'+action.upper(),'bookings',bid,reason or action)
        after = _onec_bed_registry_row(db, oid, bed_id) if bed_id else None
        event_type = {'confirm':'BOOKING_CONFIRMED','cancel':'BOOKING_ADMIN_CANCELLED','no_show':'BOOKING_NO_SHOW'}[action]
        event = {
            'event_id': str(uuid.uuid4()), 'organization_id': int(oid),
            'source_method': 'POST', 'source_path': f'/api/admin/bookings/{bid}/{action}', 'source_status_code': 200,
            'event_type': event_type, 'booking_id': int(bid), 'booking_mode': booking_context['booking_mode'],
            'bed_id': bed_id, 'pool_id': pool_id,
            'previous_occupancy_status': previous_bed_status or ('SLOT_RESERVED' if pool_id else None),
            'occupancy_status': (after.get('occupancy_status') if after else ('SLOT_RESERVED' if pool_id and action == 'confirm' else 'SLOT_FREE' if pool_id else None)),
            'check_in_date': str(booking_context['check_in_date'])[:10] if booking_context.get('check_in_date') else None,
            'check_out_date': str(booking_context['check_out_date'])[:10] if booking_context.get('check_out_date') else None,
            'summary': f'Администратор: {action} заявки №{bid}' + (f' · место {bed_id}' if bed_id else f' · пул {pool_id}') + (f' · {str(booking_context["check_in_date"])[:10]} — {str(booking_context["check_out_date"])[:10]}' if booking_context.get('check_in_date') and booking_context.get('check_out_date') else ''),
        }
        _store_onec_system_event(db, event)
        db.commit()
        _schedule_onec_system_event(background_tasks, event)
        return {'ok':True}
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
    # A NONE on ANY live ticket is a login-wide prohibition, including partners.
    # No invented reasons for legacy NONE records; keep them prohibited until reviewed.
    found = rows(db, """SELECT DISTINCT lower(blocked.login) AS login_key,
        COALESCE(v.violation_1,0) AS violation_1, COALESCE(v.violation_2,0) AS violation_2,
        v.reason AS violation_reason
        FROM dorm_booking.users blocked
        LEFT JOIN dorm_booking.student_settlement_violations v
          ON v.organization_id=blocked.organization_id AND v.login_key=lower(blocked.login)
        WHERE blocked.organization_id=:org AND blocked.role='STUDENT' AND blocked.deleted_at IS NULL
          AND blocked.allowed_dormitory_group='NONE'
          AND (CAST(:login AS text) IS NULL OR lower(blocked.login)=lower(:login))""", org=organization_id, login=login)
    return {r['login_key']: {'settlement_blocked': True, 'violation_1': int(r.get('violation_1') or 0),
            'violation_2': int(r.get('violation_2') or 0), 'violation_reason': r.get('violation_reason') or '',
            'message': (('Прочее: ' if not (r.get('violation_1') or r.get('violation_2')) and not str(r.get('violation_reason') or '').casefold().startswith('прочее:') else '') + r['violation_reason']) if r.get('violation_reason') else LEGACY_VIOLATION_REASON}
            for r in found if 'login_key' in r}


def student_restriction(db, user):
    """Return a settlement restriction only while the organization's placement policy is enabled.

    The stored NONE assignment and its reason are intentionally retained when the
    setting is switched off, but they must not affect the legacy booking flow,
    catalog visibility, student profile, or partner/home inventory permissions.
    """
    if not user or user.get('role') != 'STUDENT' or not user.get('organization_id') or not user.get('login'):
        return {}
    if not student_dormitory_assignment_required(db, int(user['organization_id'])):
        return {}
    return student_restrictions(db, user['organization_id'], user['login']).get(str(user['login']).lower(), {})


def apply_student_violations(db, org, login, values=None):
    # All callers already hold the same per-login transaction advisory lock.
    # Reasons are one record for the whole login, not copies on student tickets.
    blocked = scalar(db, """SELECT EXISTS(SELECT 1 FROM dorm_booking.users
        WHERE organization_id=:org AND lower(login)=lower(:login) AND role='STUDENT'
          AND deleted_at IS NULL AND allowed_dormitory_group='NONE')""", org=org, login=login)
    if not blocked:
        db.execute(text("DELETE FROM dorm_booking.student_settlement_violations WHERE organization_id=:org AND login_key=lower(:login)"), {'org':org,'login':login})
    elif values is not None and values[2]:
        try:
            a,b,reason=normalize_violations(*values, required=True)
        except ValueError as exc:
            fail(str(exc),422)
        db.execute(text("""INSERT INTO dorm_booking.student_settlement_violations(organization_id,login_key,violation_1,violation_2,reason)
            VALUES(:org,lower(:login),:a,:b,:reason) ON CONFLICT(organization_id,login_key)
            DO UPDATE SET violation_1=EXCLUDED.violation_1,violation_2=EXCLUDED.violation_2,reason=EXCLUDED.reason,updated_at=now()"""),
            {'org':org,'login':login,'a':a,'b':b,'reason':reason})


def enrich_student_violations(db, users, org):
    # Keep the stored assignments for a future re-enable, but do not expose them
    # as active restrictions or let them reveal stale reasons while the feature is off.
    enabled = student_dormitory_assignment_required(db, int(org))
    restrictions = student_restrictions(db, org) if enabled else {}
    for user in users:
        if user.get('role') == 'STUDENT':
            user.update(restrictions.get(str(user['login']).lower(), {'settlement_blocked':False,'violation_1':0,'violation_2':0,'violation_reason':''}))
    return users


def require_student_booking_permission(db, user, *, lock=False):
    if user.get('role') != 'STUDENT':
        return
    if lock:
        db.execute(text('SELECT pg_advisory_xact_lock(hashtext(:org),hashtext(:login))'),
                   {'org':str(user['organization_id']),'login':str(user['login']).lower()})
    # Settlement restrictions are target-building scoped and are checked by
    # enforce_student_settlement_eligibility after the offer's host is resolved.
    if not str(user.get('student_ticket_number') or '').strip() or user.get('selected_student_card') is False:
        fail('Выберите номер студенческого билета в личном кабинете.', 409)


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
    """Validate the controlled student settlement groups and approved academic-year periods.

    NULL group means not processed; NONE is an explicit prohibition. An open-ended
    end date is represented by until_study_end and requires a known study end date.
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
        if end_date:
            raise ValueError('Для периода «до окончания срока обучения» очистите дату окончания поселения.')
        if not study_end_date:
            raise ValueError('Нельзя выбрать «до окончания срока обучения»: у студента не заполнена дата окончания обучения.')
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
    return start >= policy['start_date'] and finish <= policy['end_date'] + timedelta(days=1) and finish > start


def student_card_building_permission(card: dict, building: dict, policy: dict, today: date) -> tuple[bool, str]:
    if card.get('status') != 'ACTIVE':
        return False, 'Студенческий билет неактивен'
    if card.get('study_status') != 'STUDYING':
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
          AND (b.organization_id=:org OR dorm_booking.partner_can_book(:org,b.organization_id))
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
          AND dorm_booking.partner_can_book(:org,b.organization_id)""",
        id=building_id, org=user['organization_id'])


def is_partner_building(db: Session, user: Optional[dict], building_id: int) -> bool:
    return bool(partner_host_id(db, user, building_id))


def enforce_student_settlement_eligibility(db: Session, user: dict, building_id: int,
                                            start: Optional[date] = None, finish: Optional[date] = None):
    # Partner buildings are outside the student's home-university restriction.
    # Their availability is controlled by partner_can_book and the host's own rules.
    if is_partner_building(db, user, building_id):
        return {'enabled': False, 'partner_rules': True}
    # Both NONE and the violation reason are part of the optional placement policy.
    # With the checkbox disabled, preserve the original unrestricted home booking flow.
    if not student_dormitory_assignment_required(db, int(user['organization_id'])):
        return {'enabled': False, 'categories': (), 'partner_rules': False}
    restriction = student_restriction(db, user)
    if restriction:
        fail('Бронирование в общежитиях вашей организации запрещено: ' + restriction['message'],403)
    policy = student_settlement_policy(db, user)
    if not policy.get('enabled'):
        return policy
    building = row(db, 'SELECT settlement_category FROM dorm_booking.buildings WHERE id=:id', id=building_id)
    if not policy.get('categories'):
        fail('Доступные общежития для этого студента ещё не назначены или поселение запрещено. Обратитесь к администратору организации.', 409)
    if not building or building.get('settlement_category') not in policy['categories']:
        fail('Это общежитие не входит в перечень доступных для вашего студенческого билета.', 403)
    if start is not None and finish is not None and not student_settlement_period_allowed(policy, start, finish):
        fail('Выбранные даты не входят в назначенный период поселения. Обратитесь к администратору организации.', 409)
    return policy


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
            gender,citizenship_category,student_ticket_number,status,deleted_at
            FROM dorm_booking.users WHERE organization_id=:org AND lower(login)=lower(:login)
            ORDER BY id FOR UPDATE''', org=oid, login=login)
        if existing and (body.role != 'STUDENT' or any(item['role'] != 'STUDENT' for item in existing)):
            fail('Этот логин уже используется другой учётной записью.', 409)
        if any(item.get('deleted_at') for item in existing):
            fail('Этот логин принадлежит удалённой учётной записи. Используйте другой логин.', 409)

        if existing:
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
            if not any(item['status'] in ('ACTIVE', 'PENDING') for item in existing):
                fail('Все записи этого логина заблокированы. Сначала разблокируйте студента.', 409)
            password_hash = existing[0]['password_hash']
            account_status = 'ACTIVE' if any(item['status'] == 'ACTIVE' for item in existing) else 'PENDING'
        else:
            password_hash = make_hash(body.password)
            account_status = 'ACTIVE' if body.role == 'ORG_ADMIN' else 'PENDING'

        uid = scalar(db, '''INSERT INTO dorm_booking.users
           (organization_id,login,last_name,first_name,middle_name,gender,citizenship_category,
            role,password_hash,study_status,study_start_date,study_end_date,education_basis,faculty,
            education_program,course_number,education_level,study_form,group_name,status,benefit,student_ticket_number,
            allowed_dormitory_group,settlement_start_date,settlement_end_date,settlement_until_study_end)
           VALUES(:org,:login,:last,:first,:middle,:gender,:cit,:role,:password_hash,:study_status,:study_start,
            :study_end,:basis,:faculty,:program,:course,:level,:form,:group_name,:status,:benefit,:ticket,
            :placement_group,:settlement_start,:settlement_end,:settlement_until)
           RETURNING id''',
           org=oid, login=login, last=body.last_name.strip(), first=body.first_name.strip(),
           middle=body.middle_name.strip() if body.middle_name else None,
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


@app.put('/api/admin/users/{user_id}/status')
def admin_user_status(user_id: int, body: StudentStatusIn,
                      db: Session = Depends(db_session), u: dict = Depends(current_user)):
    oid = org_admin(u)
    if body.status not in ('ACTIVE', 'BLOCKED'):
        fail('Допускается только активация или блокировка пользователя.', 422)
    target = row(db, """SELECT id,role,status FROM dorm_booking.users
        WHERE id=:id AND organization_id=:org AND deleted_at IS NULL""", id=user_id, org=oid)
    if not target or target['role'] not in ('STUDENT', 'GUEST', 'ORG_ADMIN'):
        fail('Пользователь не найден', 404)
    if body.status == 'BLOCKED' and user_id == u['id']:
        fail('Нельзя заблокировать собственную учётную запись.', 409)
    if target['status'] == body.status:
        if body.status == 'BLOCKED':
            revoke_user_sessions(db, user_id)
            db.commit()
        return {'ok': True, 'unchanged': True}

    try:
        if target['role'] == 'ORG_ADMIN' and body.status == 'BLOCKED':
            db.execute(text('SELECT id FROM dorm_booking.organizations WHERE id=:org FOR UPDATE'),
                       {'org': oid})
            organization_status = scalar(db, "SELECT status FROM dorm_booking.organizations WHERE id=:org", org=oid)
            active_admins = scalar(db, """SELECT count(*) FROM dorm_booking.users
                WHERE organization_id=:org AND role='ORG_ADMIN'
                  AND status='ACTIVE' AND deleted_at IS NULL""", org=oid) or 0
            if organization_status == 'ACTIVE' and active_admins <= 1:
                fail('Нельзя заблокировать последнего активного администратора организации.', 409)

        db.execute(text("""UPDATE dorm_booking.users SET status=:status
            WHERE id=:id AND organization_id=:org AND deleted_at IS NULL"""),
            {'status': body.status, 'id': user_id, 'org': oid})
        if body.status == 'BLOCKED':
            revoke_user_sessions(db, user_id)
        log(db, u, 'USER_STATUS_CHANGED', 'users', user_id, body.status)
        db.commit()
        return {'ok': True}
    except HTTPException:
        db.rollback()
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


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
def admin_bulk_block_users(body: BulkUserBlockIn,
                           db: Session = Depends(db_session), u: dict = Depends(current_user)):
    oid = org_admin(u)
    user_ids = list(dict.fromkeys(body.user_ids))
    if len(user_ids) > 5000:
        fail('За одну операцию можно выбрать не более 5000 пользователей.', 422)
    if u['id'] in user_ids:
        fail('Нельзя заблокировать собственную учётную запись.', 409)

    placeholders = ','.join(f':id_{index}' for index in range(len(user_ids)))
    params = {'org': oid, **{f'id_{index}': value for index, value in enumerate(user_ids)}}
    targets = rows(db, f"""SELECT id,role,status FROM dorm_booking.users
        WHERE organization_id=:org AND deleted_at IS NULL AND id IN ({placeholders})
        ORDER BY id FOR UPDATE""", **params)
    allowed_roles = {'STUDENT', 'GUEST', 'ORG_ADMIN'}
    if len(targets) != len(user_ids) or any(item['role'] not in allowed_roles for item in targets):
        fail('Выберите только существующих пользователей этой организации.', 422)

    selected_active_admins = sum(1 for item in targets
        if item['role'] == 'ORG_ADMIN' and item['status'] == 'ACTIVE')
    if selected_active_admins:
        db.execute(text('SELECT id FROM dorm_booking.organizations WHERE id=:org FOR UPDATE'), {'org': oid})
        active_org_admins = scalar(db, """SELECT count(*) FROM dorm_booking.users
            WHERE organization_id=:org AND role='ORG_ADMIN' AND status='ACTIVE' AND deleted_at IS NULL""",
            org=oid) or 0
        organization_status = scalar(db, "SELECT status FROM dorm_booking.organizations WHERE id=:org", org=oid)
        if organization_status == 'ACTIVE' and selected_active_admins >= active_org_admins:
            fail('Нельзя заблокировать всех активных администраторов организации. Оставьте минимум одного активного администратора.', 409)

    to_block = [item['id'] for item in targets if item['status'] != 'BLOCKED']
    changed = len(to_block)
    try:
        if to_block:
            block_placeholders = ','.join(f':block_id_{index}' for index in range(len(to_block)))
            block_params = {'org': oid, **{f'block_id_{index}': value for index, value in enumerate(to_block)}}
            db.execute(text(f"""UPDATE dorm_booking.users SET status='BLOCKED'
                WHERE id IN ({block_placeholders}) AND organization_id=:org AND deleted_at IS NULL
                  AND status<>'BLOCKED'"""), block_params)
            log(db, u, 'USERS_BULK_BLOCKED', 'users', None,
                message=f'Заблокировано пользователей: {changed}',
                details={'user_ids': to_block, 'count': changed})
        session_placeholders = ','.join(f':session_id_{index}' for index in range(len(user_ids)))
        session_params = {f'session_id_{index}': value for index, value in enumerate(user_ids)}
        db.execute(text(f"""UPDATE dorm_booking.auth_sessions SET revoked_at=now()
            WHERE user_id IN ({session_placeholders}) AND revoked_at IS NULL"""), session_params)
        db.commit()
        return {'count': changed, 'unchanged': len(user_ids) - changed}
    except HTTPException:
        db.rollback()
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


@app.post('/api/admin/users/bulk-unblock')
def admin_bulk_unblock_users(body: BulkUserBlockIn,
                             db: Session = Depends(db_session), u: dict = Depends(current_user)):
    oid = org_admin(u)
    user_ids = list(dict.fromkeys(body.user_ids))
    if len(user_ids) > 5000:
        fail('За одну операцию можно выбрать не более 5000 пользователей.', 422)

    placeholders = ','.join(f':id_{index}' for index in range(len(user_ids)))
    params = {'org': oid, **{f'id_{index}': value for index, value in enumerate(user_ids)}}
    targets = rows(db, f"""SELECT id,role,status FROM dorm_booking.users
        WHERE organization_id=:org AND deleted_at IS NULL AND id IN ({placeholders})
        ORDER BY id FOR UPDATE""", **params)
    allowed_roles = {'STUDENT', 'GUEST', 'ORG_ADMIN'}
    if len(targets) != len(user_ids) or any(item['role'] not in allowed_roles for item in targets):
        fail('Выберите только существующих пользователей этой организации.', 422)

    to_unblock = [item['id'] for item in targets if item['status'] == 'BLOCKED']
    changed = len(to_unblock)
    try:
        if to_unblock:
            unblock_placeholders = ','.join(f':unblock_id_{index}' for index in range(len(to_unblock)))
            unblock_params = {'org': oid, **{f'unblock_id_{index}': value for index, value in enumerate(to_unblock)}}
            db.execute(text(f"""UPDATE dorm_booking.users SET status='ACTIVE'
                WHERE id IN ({unblock_placeholders}) AND organization_id=:org AND deleted_at IS NULL
                  AND status='BLOCKED'"""), unblock_params)
            log(db, u, 'USERS_BULK_UNBLOCKED', 'users', None,
                message=f'Разблокировано пользователей: {changed}',
                details={'user_ids': to_unblock, 'count': changed})
        db.commit()
        return {'count': changed, 'unchanged': len(user_ids) - changed}
    except HTTPException:
        db.rollback()
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise wrap_db_error(exc)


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
            if not (existing_statuses & {'ACTIVE', 'PENDING'}):
                for profile in profiles:
                    errors.append({'row': profile['row'], 'error': 'Все записи этого логина заблокированы. Сначала разблокируйте студента.'})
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
        state.occupancy_status, occupancy_owner.login AS occupancy_login
      FROM dorm_booking.beds b
      JOIN dorm_booking.rooms r ON r.id=b.room_id AND r.organization_id=b.organization_id
      JOIN dorm_booking.floors f ON f.id=r.floor_id AND f.organization_id=r.organization_id
      JOIN dorm_booking.buildings bu ON bu.id=r.building_id AND bu.organization_id=r.organization_id
      LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id AND bl.organization_id=r.organization_id
      LEFT JOIN dorm_booking.comfort_categories cc
        ON cc.id=r.comfort_category_id AND cc.organization_id=r.organization_id
      CROSS JOIN LATERAL (SELECT {BED_OCCUPANCY_STATUS_SQL} AS occupancy_status) state
      LEFT JOIN LATERAL (
        SELECT occupant.login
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
            AND bp_owner.check_in_date<={BED_OCCUPANCY_TODAY_SQL} THEN 1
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
            item.get('pool_id') or '', item.get('pool_name') or '',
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
        'Статус комнаты', 'Статус этажа', 'Статус блока', 'ID пула', 'Название пула']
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
          pool.name AS pool_name,bk.booking_amount,bk.tariff_amount_snapshot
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
        item.get('booking_amount'), item.get('tariff_amount_snapshot'),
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
        'Снимок тарифа']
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
            'evamaps_public_key': os.environ.get('EVAMAPS_PUBLIC_KEY', '').strip()}


class QuoteInput(BaseModel):
    student_card_id: Optional[int] = Field(default=None, gt=0)
    mode: str
    offer_id: int
    check_in: date
    check_out: Optional[date] = None  # Only the guest specifies checkout


@app.post('/api/quote')
def quote(body: QuoteInput, db: Session=Depends(db_session), u:dict=Depends(current_user)):
    roles(u,'STUDENT','GUEST')
    verify_catalog_student_card(u, getattr(body, 'student_card_id', None))
    require_student_booking_permission(db, u)
    offer_building_id = require_guest_offer(db,u,body.mode,body.offer_id)
    host_org_id = partner_host_id(db, u, offer_building_id)
    finish, _ = (booking_period_for_person(db, u, body.check_in, body.check_out, host_org_id=host_org_id)
                 if host_org_id else booking_period_for_person(db, u, body.check_in, body.check_out))
    category='GUEST' if u['role']=='GUEST' else u.get('education_basis')
    citizenship=u.get('citizenship_category')
    if not category or not citizenship:
        fail('У пользователя не указана категория проживания или гражданство')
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
    if u.get('role') == 'STUDENT' and offer_building_id is not None:
        enforce_student_settlement_eligibility(db, u, offer_building_id, body.check_in, finish)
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
             SELECT 1 FROM dorm_booking.quota_slots sl
             WHERE sl.pool_id=:pool AND sl.status='ACTIVE'
               AND NOT EXISTS(SELECT 1 FROM dorm_booking.quota_slot_periods qp
                 WHERE qp.slot_id=sl.id AND qp.status='ACTIVE'
                 AND daterange(qp.check_in_date,qp.check_out_date,'[)')
                     && daterange(CAST(:start AS date),CAST(:finish AS date),'[)')))
             """, pool=body.offer_id,start=body.check_in,finish=finish)
        if not free_slot:
            fail('На выбранные даты в пуле уже нет свободных мест', 409)
        physical_available = scalar(db, """SELECT q.inventory_mode <> 'PHYSICAL' OR EXISTS (
              SELECT 1 FROM dorm_booking.quota_pool_beds member
              JOIN dorm_booking.beds b ON b.id=member.bed_id
              JOIN dorm_booking.rooms r ON r.id=b.room_id AND r.status='ACTIVE'
              JOIN dorm_booking.floors f ON f.id=r.floor_id AND f.status='ACTIVE'
              LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id
              WHERE member.pool_id=q.id AND b.status IN ('DRAFT','INACTIVE')
                AND (bl.id IS NULL OR bl.status='ACTIVE')
                AND dorm_booking.bed_allowed_for_gender(b.id,:gender)
                AND NOT EXISTS(SELECT 1 FROM dorm_booking.bed_periods bp
                    WHERE bp.bed_id=b.id AND bp.status='ACTIVE'
                      AND daterange(bp.check_in_date,bp.check_out_date,'[)')
                        && daterange(CAST(:start AS date),CAST(:finish AS date),'[)')))
             FROM dorm_booking.quota_pools q WHERE q.id=:pool""",
             pool=body.offer_id,gender=u.get('gender'),start=body.check_in,finish=finish)
        if not physical_available:
            fail('На выбранные даты нет свободных физических мест, подходящих вам по полу', 409)
    tariff_id=scalar(db,"""SELECT dorm_booking.assigned_tariff_id(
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
                               body.offer_id if body.mode=='EXACT_BED' else None)
    return {'tariff_id':tariff_id, 'building_name':building_photo.get('building_name'),
            'photo_url':images[0]['relative_path'] if images else None,'photos':images,
            'monthly_amount':float(tariff['amount']),'tariff_unit':tariff['billing_unit'],
            'stay_amount':float(stay),'booking_amount':float(fee['result_amount']),
            'mode':fee['mode'],'coefficient':float(fee['coefficient']) if fee['coefficient'] is not None else None}


class NewBlock(BaseModel):
    building_id: int
    floor_id: int
    name: str = Field(min_length=1,max_length=150)
    gender_policy: str='ANY'


@app.post('/api/admin/blocks')
def add_block(body: NewBlock,db:Session=Depends(db_session),u:dict=Depends(current_user)):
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
        db.commit()
        return {'id':bid}
    except SQLAlchemyError as e:
        db.rollback()
        raise wrap_db_error(e)


class BookingRulesSettings(BaseModel):
    start_min_days: int = Field(ge=0, le=365)
    start_max_days: int = Field(ge=0, le=365)
    paid_max_months: int = Field(ge=1, le=120)
    guest_max_days: int = Field(ge=1, le=365)
    budget_requires_study_end: bool = False
    require_student_dormitory_assignment: Optional[bool] = None


@app.get('/api/admin/booking-rules')
def admin_booking_rules(db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
    value=row(db, """SELECT start_min_days,start_max_days,paid_max_months,
        guest_max_days,budget_requires_study_end,require_student_dormitory_assignment FROM dorm_booking.booking_rules
        WHERE organization_id=:org""",org=oid)
    return {'configured':value is not None,
            **(value or dict(start_min_days=1,start_max_days=7,paid_max_months=12,
                              guest_max_days=7,budget_requires_study_end=False,require_student_dormitory_assignment=False))}


@app.put('/api/admin/booking-rules')
def admin_update_booking_rules(body:BookingRulesSettings,
                               db:Session=Depends(db_session),u:dict=Depends(current_user)):
    oid=org_admin(u)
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
    try:
        db.execute(text("""INSERT INTO dorm_booking.booking_rules
          (organization_id,start_min_days,start_max_days,paid_max_months,
           guest_max_days,budget_requires_study_end,require_student_dormitory_assignment)
          VALUES(:org,:min,:max,:months,:days,:study,:placement)
          ON CONFLICT (organization_id) DO UPDATE SET
          start_min_days=EXCLUDED.start_min_days,
          start_max_days=EXCLUDED.start_max_days,
          paid_max_months=EXCLUDED.paid_max_months,
          guest_max_days=EXCLUDED.guest_max_days,
          budget_requires_study_end=EXCLUDED.budget_requires_study_end,
          require_student_dormitory_assignment=EXCLUDED.require_student_dormitory_assignment"""),
          {'org':oid,'min':body.start_min_days,'max':body.start_max_days,
           'months':body.paid_max_months,'days':body.guest_max_days,
           'study':body.budget_requires_study_end,'placement':require_placement})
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



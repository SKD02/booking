"""Gazprombank test acquiring, hosted payment page. No card data is accepted.
Protocol: provided GPB documentation, CPA/RP and merchant console API v4.
"""
from __future__ import annotations
import json
import os
import re
import ssl
import threading
import time
from decimal import Decimal, ROUND_HALF_UP
from urllib.parse import urlencode, urlsplit, quote
import urllib.request
import urllib.error

TEST_HOST = 'https://lt.pga.gazprombank.ru'
MAX_CANCELLATION_HOURS = Decimal('168.00')
DEFAULT_CANCELLATION_HOURS = Decimal('24.00')
MIN_CANCELLATION_HOURS = Decimal('0.00')

def cancellation_seconds(value):
    hours = Decimal(str(value))
    if not hours.is_finite() or not MIN_CANCELLATION_HOURS <= hours <= MAX_CANCELLATION_HOURS or hours != hours.quantize(Decimal('0.01')):
        raise ValueError('Invalid cancellation hours')
    return int(hours * 3600)
TOKEN_RE = re.compile(r'^[A-Za-z0-9_-]{8,64}$')
ORDER_RE = re.compile(r'^[a-f0-9]{32}$')
class BankError(Exception):
    """Only a controlled code, never bank response bodies or credentials."""

def minor_units(value):
    n = Decimal(str(value))
    if not n.is_finite() or n < 0:
        raise ValueError('Invalid payment amount')
    result = int((n * 100).quantize(Decimal('1'), rounding=ROUND_HALF_UP))
    if result > 999999999999:
        raise ValueError('Invalid payment amount')
    return result

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

class GPBClient:
    def __init__(self, env=None, request=None):
        env = os.environ if env is None else env
        self.enabled = env.get('GPB_ENABLED','false').lower() in ('1','true','yes')
        # Explicit opt-in for isolated TEST deployments; strict mode is the default.
        self.test_use_role_permissions = (
            env.get('GPB_TEST_USE_ROLE_PERMISSIONS','false').strip().lower() == 'true'
        )
        self.merchant = env.get('GPB_MERCHANT_ID','').strip()
        self.account = env.get('GPB_ACCOUNT_ID','').strip()
        self.portal = env.get('GPB_PORTAL_ID','').strip()
        self.identifier = env.get('GPB_OPERATOR_LOGIN','').strip()
        self.password = env.get('GPB_OPERATOR_PASSWORD','')
        self.return_origin = env.get('GPB_FRONTEND_URL','').rstrip('/')
        self.callback_user = env.get('GPB_CALLBACK_BASIC_USER','')
        self.callback_password = env.get('GPB_CALLBACK_BASIC_PASSWORD','')
        self._session = None
        self._session_at = 0
        self._permission_at = 0
        self._permission_failure = None
        self._permission_failed_at = 0
        self._lock = threading.RLock()
        self._transport = request or self._http
        if self.enabled:
            if not all([self.merchant,self.account,self.portal,self.identifier,self.password,self.return_origin]):
                raise RuntimeError('GPB_ENABLED: заполните GPB_MERCHANT_ID, GPB_ACCOUNT_ID, GPB_PORTAL_ID, GPB_OPERATOR_LOGIN, GPB_OPERATOR_PASSWORD, GPB_FRONTEND_URL')
            if not TOKEN_RE.fullmatch(self.portal):
                raise RuntimeError('GPB_ENABLED: некорректная конфигурация портала или организации')
            p=urlsplit(self.return_origin)
            if p.username or p.password or p.query or p.fragment or p.path not in ('','/') or not p.hostname or not (p.scheme=='https' or (p.scheme=='http' and p.hostname in ('localhost','127.0.0.1'))):
                raise RuntimeError('GPB_FRONTEND_URL: укажите HTTPS origin или локальный адрес для теста')
            if bool(self.callback_user)!=bool(self.callback_password):
                raise RuntimeError('GPB: Basic Auth требует обе переменные')
    def _http(self, method, path, data=None, session=None):
        body=urlencode(data or {}).encode() if method=='POST' else None
        headers={'Accept':'application/json'}
        if body is not None: headers['Content-Type']='application/x-www-form-urlencoded;charset=UTF-8'
        if session: headers['X-IV-Authorization']='Session '+session
        req=urllib.request.Request(TEST_HOST+'/api/v4/'+quote(self.portal,safe='')+path,data=body,headers=headers,method=method)
        try:
            with urllib.request.build_opener(NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context())).open(req,timeout=8) as res:
                raw=res.read(262145)
                if len(raw)>262144: raise BankError('BANK_RESPONSE_TOO_LARGE')
                value=json.loads(raw) if raw else {}
                if not isinstance(value,dict): raise BankError('INVALID_BANK_RESPONSE')
                return value
        except urllib.error.HTTPError as e:
            # Do not expose bank response bodies: may contain personal data.
            raise BankError('BANK_HTTP_'+str(e.code)) from None
        except (OSError,ValueError,urllib.error.URLError) as e:
            raise BankError('BANK_UNAVAILABLE') from None
    def _login(self):
        result=self._transport('POST','/session/start',{'identifier':self.identifier,'password':self.password},None)
        session=result.get('sessionId')
        if not isinstance(session,str) or not TOKEN_RE.fullmatch(session):
            raise BankError('BANK_SESSION_UNAVAILABLE')
        self._session=session;self._session_at=time.monotonic()
        return session
    def call(self,method,path,data=None):
        with self._lock:
            session=self._session if self._session and time.monotonic()-self._session_at<45 else self._login()
            try:
                result=self._transport(method,path,data,session)
            except BankError as exc:
                if str(exc) not in ('BANK_HTTP_401','BANK_HTTP_403'):raise
                self._session=None
                # Read requests may be retried after authentication; financial
                # writes must be reconciled by the caller before any retry.
                if method!='GET':raise
                result=self._transport(method,path,data,self._login())
            if result.get('error'): raise BankError('BANK_OPERATION_REJECTED')
            return result
    def check_permissions(self):
        with self._lock:
            if self._permission_at and time.monotonic() - self._permission_at < 60:
                return

            if self._permission_failure and time.monotonic()-self._permission_failed_at<30:
                raise BankError(self._permission_failure)
            try:
                data = self.call('GET', '/merchant/statistics/permission')
            except BankError as exc:
                if str(exc) not in ('BANK_UNAVAILABLE','BANK_HTTP_502','BANK_HTTP_503','BANK_HTTP_504'):
                    raise
                # One retry of the read-only permission check after a transient fault.
                # Drop the old session to check a fresh authenticated connection.
                self._session = None
                try:
                    data = self.call('GET', '/merchant/statistics/permission')
                except BankError as retry:
                    self._permission_failure=str(retry)
                    self._permission_failed_at=time.monotonic()
                    raise
            self._permission_failure=None
            merchants = data.get('merchants') or []
            if not isinstance(merchants, list) or not all(isinstance(m, dict) for m in merchants):
                raise BankError('INVALID_BANK_RESPONSE')

            merchant = next(
                (m for m in merchants if m.get('id') == self.merchant),
                None
            )
            refund = data.get('refund')
            accounts = (merchant.get('accounts') or []) if merchant else []
            if not isinstance(accounts, list) or not all(isinstance(a, dict) for a in accounts):
                raise BankError('INVALID_BANK_RESPONSE')
            account_found = any(a.get('id') == self.account for a in accounts)

            if not merchant:
                raise BankError('MERCHANT_NOT_ACCESSIBLE')
            if not account_found:
                raise BankError('MERCHANT_ACCOUNT_MISSING')

            if self.test_use_role_permissions:
                # Test only: the actual bank still decides whether operations are permitted.
                role = merchant.get('role') or {}
                if not isinstance(role, dict):
                    raise BankError('INVALID_BANK_RESPONSE')
                permissions = role.get('permissions') or []
                if not isinstance(permissions, list) or not all(isinstance(p, dict) for p in permissions):
                    raise BankError('INVALID_BANK_RESPONSE')

                required_permissions = (
                    'REFUND_PAYMENT', 'COMPLETE_PAYMENT', 'REVERSAL_PREAUTHORIZATION'
                )
                missing_permissions = []
                for name in required_permissions:
                    values = [p[name] for p in permissions if name in p]
                    if not values or any(value != 'MANAGE' for value in values):
                        missing_permissions.append(name)

                if missing_permissions:
                    raise BankError('MERCHANT_ROLE_PERMISSION_MISSING')
                if refund is not True and refund is not False:
                    raise BankError('MERCHANT_REFUND_FLAG_INVALID')
            else:
                # Standard documented check, unchanged by default.
                if refund is not True:
                    raise BankError('MERCHANT_REFUND_PERMISSION_MISSING')

            # Cache only successful checks in BOTH modes, under the same lock.
            self._permission_at = time.monotonic()
    def hosted_url(self,order_id):
        if not ORDER_RE.fullmatch(order_id):raise ValueError('Invalid order')
        # Questionnaire uses CPA and RP (two callbacks) with the bank page.
        # Force card and preauthorization; the verified bank state still must be INTERIM_SUCCESS.
        ret=self.return_origin+'/payment/result/'+order_id
        return TEST_HOST+'/pages/?'+urlencode({'lang_code':'RU','merch_id':self.merchant,
            'back_url_s':ret,'back_url_f':ret,'o.order_id':order_id,'preauthorize':'true',
            'src.type':'card','3ds2.supported':'true'})
    def _trx(self,token,suffix=''):
        if not isinstance(token,str) or not TOKEN_RE.fullmatch(token):raise BankError('INVALID_BANK_TOKEN')
        return '/merchant/history/trx/'+quote(token,safe='')+suffix
    def history(self,token):
        return self.call('GET',self._trx(token))
    def capture(self,token,amount):
        return self.call('POST',self._trx(token,'/complete'),{'amount':str(amount),'currency':'RUB'})
    def release(self,token,amount,order_id):
        return self.call('POST',self._trx(token,'/refund'),{'amount':str(amount),'currency':'RUB',
                    'comment':'Отмена бронирования','externalId':'booking-'+order_id})
    def matching(self,details,order):
        """Compare authenticated bank transaction against immutable local order."""
        if details.get('token') != order['bank_token'] or details.get('merchantId')!=self.merchant:
            return False
        params=details.get('params') or {}
        if not isinstance(params,dict):return False
        if params.get('order_id') not in (None,order['id']):return False
        if details.get('merchantTrx') not in (None,'',order['id']):return False
        if params.get('order_id')!=order['id'] and details.get('merchantTrx')!=order['id']:
            # Early terminal errors may not contain merchant order metadata.
            # A token bound by CPA plus merchant match can only mark failure.
            if details.get('status') not in ('DECLINED','ERROR','FAILED'):return False
        if details.get('accountId') not in (None,'',self.account):return False
        return True
    def matching_amount(self,details,order):
        try:return details.get('currency')=='RUB' and Decimal(str(details.get('amount')))==Decimal(order['amount_minor'])
        except Exception:return False

def bank_outcome(details):
    status=details.get('status')
    # The authenticated history API documents extendedCode as optional.
    # A known positive intermediate state for our preauthorization is sufficient
    # when that optional field is absent, but never accept a conflicting code.
    if status=='INTERIM_SUCCESS' and details.get('extendedCode') in (None,'','PREAUTHORIZATION_OK'): return 'HELD'
    if status=='SUCCESS': return 'CAPTURED'
    if status in ('REFUND','REVERSED'):return 'RELEASED'
    if status in ('DECLINED','ERROR','FAILED'): return 'FAILED'
    return 'PENDING'

def full_release_confirmed(details,amount):
    try:
        if Decimal(str(details.get('refundAmount',0)))>=Decimal(amount):return True
        refunds=details.get('refunds') or []
        return sum(Decimal(str(r.get('amount',0))) for r in refunds if r.get('status')=='SUCCESS' and r.get('action') in ('REVERSAL','REFUND'))>=Decimal(amount)
    except Exception:return False


def partial_release_detected(details,amount):
    """Known partial refund must be reconciled, not followed by a full refund."""
    try:
        # Bank may provide an aggregate or individual refund records; do not sum
        # both representations of the same money.
        total=Decimal(str(details.get('refundAmount') or 0))
        refunds=details.get('refunds') or []
        per_item=sum((Decimal(str(r.get('amount') or 0)) for r in refunds
                      if r.get('status')=='SUCCESS' and r.get('action') in ('REVERSAL','REFUND')),Decimal(0))
        total=max(total,per_item)
        return total.is_finite() and Decimal(0)<total<Decimal(amount)
    except (ValueError,TypeError,ArithmeticError,AttributeError):
        return False

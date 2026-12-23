"""Bounded, asynchronous callback audit. No network calls or payment writes.

The caller supplies snapshots containing only allowlisted metadata; the writer
runs in a separate thread/transaction. The response never waits for the writer.
"""
from datetime import datetime, timezone
from queue import Queue, Empty, Full
from threading import Event, Lock, Thread
from time import monotonic
import hashlib
import logging
import re

LOG = logging.getLogger("dorm_booking.gpb_diagnostics")
ORDER = re.compile(r"^[a-f0-9]{32}$")
TRACE = re.compile(r"^[a-f0-9]{12}$")
STAGES = frozenset(("ingress", "validate", "db_order_lock", "db_user",
                    "quote_and_arrival", "quote_permission", "quote_active_booking", "quote_rate", "quote_offer",
                    "quote_guest_period", "quote_arrival_slot", "quote_quota_lock", "quote_bundle", "db_bind_token", "db_commit",
                    "rp_received_commit", "rp_relock", "rp_reconcile",
                    "rp_ack", "rollback", "xml_response", "asgi_send"))
FIELDS = ("order_id", "merchant_id", "transaction_id")
STATES = frozenset(("AWAITING", "HELD", "CAPTURE_PENDING", "CAPTURED",
                    "RELEASE_PENDING", "RELEASED", "FAILED", "REVIEW"))
RESULTS = frozenset(("accepted", "already_bound", "disabled", "invalid_fields_or_auth",
    "order_not_found", "order_not_awaiting", "order_expired", "token_mismatch",
    "user_unavailable", "price_or_provider_changed", "booking_period_changed", "quota_reservation_missing", "value_error", "active_booking",
    "arrival_passed", "arrival_taken", "bundle_unavailable", "bundle_consent_missing",
    "bed_unavailable", "tariff_unavailable", "bundle_tariff_unavailable", "gender_mismatch",
    "offer_not_found", "offer_not_allowed", "student_card_missing", "user_attributes_missing",
    "period_invalid", "guest_period_unavailable", "room_selection_invalid", "settlement_blocked",
    "unknown_transaction", "registered", "awaiting_verified_result", "not_set",
    "response_not_generated", "http_rejected", "http_redirect", "response_incomplete", "handler_exception",
    "connection_cancelled", "APP_RECONCILIATION_ERROR", "DB_UNKNOWN",
    "BANK_PENDING", "BANK_IDENTITY_UNVERIFIED", "BANK_UNAVAILABLE", "BANK_SESSION_UNAVAILABLE",
    "BOOKING_TEMPORARILY_UNAVAILABLE"))

def bank_fingerprint(token):
    # A transaction identifier, not a card number. Never store the full value.
    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", token):
        return None
    return hashlib.sha256(token.encode("ascii")).hexdigest()[:16]

def safe_reason(value):
    if not isinstance(value, str) or len(value)>120:return None
    if value in RESULTS or re.fullmatch(r"(?:DB_[A-Z0-9]{5}|APP_HTTP_[0-9]{3}|BANK_HTTP_[0-9]{3})", value):
        return value
    if value.startswith("awaiting_verified_result:"):
        suffix = safe_reason(value.split(":",1)[1])
        return "awaiting_verified_result:"+suffix if suffix and not suffix.startswith("awaiting_verified_result") else "awaiting_verified_result"
    return "UNKNOWN"

def snapshot(trace, phase):
    """Build new immutable-by-convention data, never serialize request/exception."""
    def integer(v,cap=86400000):
        return max(0,min(cap,v)) if isinstance(v,int) and not isinstance(v,bool) else None
    def enum(v,allowed):return v if isinstance(v,str) and v in allowed else None
    def match(v,rx):return v if isinstance(v,str) and rx.fullmatch(v) else None
    def flag(v):return v if isinstance(v,bool) else None
    check=trace.get("checks") or {}
    details={
        "trace_id":match(trace.get("id"),TRACE),"phase":phase,
        "callback":enum(trace.get("kind"),("CPA","RP","UNKNOWN")),
        "path":enum(trace.get("path"),("/gpb/checkAvail.html","/api/gpb/checkAvail.html",
                                       "/gpb/paymentReg.html","/api/gpb/paymentReg.html","unrecognized_gpb_path")),
        "path_exact":flag(trace.get("path_exact")),
        "redirect_location_present":flag(trace.get("redirect_location_present")),
        "method":enum(trace.get("method"),("GET","POST","HEAD","OPTIONS","OTHER")),
        "stage":enum(trace.get("stage"),STAGES),
        "failed_stage":enum(trace.get("failed_stage"),STAGES),
        "reason":safe_reason(trace.get("result")),
        "order_id":match(trace.get("order_id"),ORDER),
        "bank_fingerprint":match(trace.get("bank_fingerprint"),re.compile(r"^[a-f0-9]{16}$")),
        "order_state":enum(trace.get("order_state"),STATES),
        "bank_token_bound":flag(trace.get("bank_token_bound")),
        "merchant_match":flag(check.get("merchant_match")),
        "basic_auth":enum(check.get("basic_auth"),("not_configured","passed","failed")),
        "order_format_valid":flag(check.get("order_format_valid")),
        "transaction_format_valid":flag(check.get("transaction_format_valid")),
        "field_counts":{name: enum((check.get("field_counts") or {}).get(name),("missing","single","duplicate")) for name in FIELDS},
        "http_status":integer(trace.get("http_status"),599),
        "xml_code":enum(trace.get("code"),("1","2")),
        "content_type":enum(trace.get("content_type"),("application/xml","text/xml","application/json","text/plain","text/html","other")),
        "response_started":flag(trace.get("response_started")),
        "body_sent":flag(trace.get("body_sent")),
        "body_bytes":integer(trace.get("body_bytes"),1048576),
        "elapsed_ms":integer(trace.get("elapsed_ms")),
        "sqlstate":match(trace.get("sqlstate"),re.compile(r"^[A-Z0-9]{5}$")),
        "exception_type":enum(trace.get("exception_type"),("SQLAlchemyError","HTTPException","ValueError","TypeError",
                 "KeyError","CancelledError","TimeoutError","ConnectionError","RuntimeError","Other")),
        "reconciliation_error":safe_reason(trace.get("reconciliation_error")),
        "stage_times_ms":[],
    }
    for stage, ms in trace.get("stage_times_ms", ())[:32]:
        if stage in STAGES and integer(ms) is not None:
            details["stage_times_ms"].append({"stage":stage,"ms":integer(ms)})
    return details

def event_record(details):
    phase=details["phase"]
    kind=details["callback"] or "CALLBACK"
    if phase=="IN":
        event,result,message="GPB_CALLBACK_IN","INFO",f"{kind}: запрос достиг FastAPI"
    elif phase=="SLOW":
        event,result,message="GPB_CALLBACK_SLOW","INFO",f"{kind}: запрос ещё выполняется, этап {details['stage']}"
    else:
        successful=(details["http_status"]==200 and details["xml_code"]=="1"
                    and details["body_sent"] is True and not details["exception_type"]
                    and details["content_type"] in ("application/xml","text/xml"))
        waiting=details["body_sent"] is True and (details["reason"] or "").startswith("awaiting_verified_result")
        event="GPB_CALLBACK_OUT";result="SUCCESS" if successful else "INFO" if waiting else "ERROR"
        message=f"{kind}: HTTP {details['http_status'] or '—'}, XML {details['xml_code'] or '—'}, {details['reason'] or '—'}"
    message += f" · trace {details['trace_id']}"
    if details["order_id"]:message+=" · "+details["order_id"]
    return {"event":event,"result":result,"message":message,"details":details,
            "created_at":datetime.now(timezone.utc)}

class CallbackDiagnostics:
    """One bounded writer per process; no polling of the bank; no synchronous DB."""
    def __init__(self,enabled=True,capacity=512,per_minute=120):
        self.enabled=enabled
        self.queue=Queue(maxsize=capacity)
        self.lock=Lock()
        self.active={}
        self.per_minute=per_minute
        self.tokens=float(per_minute)
        self.token_at=monotonic()
        self.dropped=0
        self.write_failures=0
        self.written=0
        self.last_error=None
        self.last_write=None
        self.stop_event=Event()
        self.thread=None

    def _enqueue(self,details):
        try:self.queue.put_nowait(event_record(details))
        except Full:
            with self.lock:self.dropped+=1

    def begin(self,trace):
        if not self.enabled:return False
        now=monotonic()
        with self.lock:
            self.tokens=min(self.per_minute,self.tokens+(now-self.token_at)*self.per_minute/60)
            self.token_at=now
            if self.tokens<1 or len(self.active)>=self.per_minute:
                self.dropped+=1;return False
            self.tokens-=1
            self.active[trace["id"]]={"start":now,"checkpoint":now,"count":0,"latest":snapshot(trace,"SLOW")}
        self._enqueue(snapshot(trace,"IN"))
        return True

    def progress(self,trace):
        if not trace.get("persist"):return
        with self.lock:
            item=self.active.get(trace["id"])
            if item:item["latest"]=snapshot(trace,"SLOW")

    def finish(self,trace):
        if not trace.get("persist"):return
        with self.lock:self.active.pop(trace["id"],None)
        self._enqueue(snapshot(trace,"OUT"))

    def _slow(self):
        now=monotonic();pending=[]
        with self.lock:
            for item in self.active.values():
                if item["count"]>=5 or now-item["checkpoint"]<3:continue
                item["checkpoint"]=now;item["count"]+=1
                pending.append({**item["latest"],"elapsed_ms":int((now-item["start"])*1000)})
        for details in pending:self._enqueue(details)

    def note_internal_failure(self):
        with self.lock:
            self.dropped+=1
            self.last_error="AUDIT_INTERNAL_ERROR"

    def status(self):
        with self.lock:
            return {"enabled":self.enabled,"writer_running":bool(self.thread and self.thread.is_alive()),
                    "pending_records":self.queue.qsize(),"in_flight":len(self.active),
                    "dropped_records_or_callbacks":self.dropped,"write_failures":self.write_failures,
                    "written":self.written,"last_writer_error":self.last_error,"last_write_at":self.last_write,
                    "scope":"process"}

    def start(self,writer):
        if not self.enabled or (self.thread and self.thread.is_alive()):return
        self.stop_event.clear()
        def loop():
            while not self.stop_event.is_set():
                self._slow()
                try:batch=[self.queue.get(timeout=1)]
                except Empty:continue
                for _ in range(31):
                    try:batch.append(self.queue.get_nowait())
                    except Empty:break
                for attempt,delay in enumerate((1,5,15),1):
                    try:
                        writer(batch)
                        with self.lock:
                            self.written+=len(batch);self.last_error=None
                            self.last_write=datetime.now(timezone.utc).isoformat()
                        break
                    except Exception as exc:
                        # Only PostgreSQL SQLSTATE, never raw exception text.
                        cause=getattr(exc,"orig",None) or exc
                        code=getattr(cause,"sqlstate",None) or getattr(cause,"pgcode",None)
                        safe="DB_"+code if isinstance(code,str) and re.fullmatch(r"[A-Z0-9]{5}",code) else "AUDIT_WRITE_FAILED"
                        # No raw DB error/SQL parameters in logs. A write failure
                        # is observable in status, independently of payment state.
                        with self.lock:
                            first=self.last_error is None
                            self.write_failures+=1;self.last_error=safe
                        if first:LOG.warning("GPB callback audit storage unavailable; code=%s; bounded retry",safe)
                        if attempt==3 or self.stop_event.wait(delay):
                            with self.lock:self.dropped+=len(batch)
                            break
        self.thread=Thread(target=loop,name="gpb-callback-audit",daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_event.set()

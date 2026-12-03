"""Organization-scoped student roommate service. No coupling to actual reservations."""
import json
import hashlib
import os
import logging
from typing import Optional, Literal
import s3_storage
from fastapi import APIRouter, Depends, HTTPException, File, Form, UploadFile, Response
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.orm import Session
import roommate_ai as ai

CONSENT_VERSION = 'roommates-v3'
AI_CONSENT_VERSIONS = ('roommates-v2', CONSENT_VERSION)
PUBLIC = '''p.user_id,p.first_name,p.faculty,p.course_number,p.about,p.preferences,
            (p.photo_key IS NOT NULL OR p.photo IS NOT NULL) AS has_photo,p.revision'''
JOIN = '''FROM dorm_booking.roommate_profiles p JOIN dorm_booking.users u
            ON u.id=p.user_id AND u.organization_id=p.organization_id'''
VISIBLE = "p.status='APPROVED' AND u.role='STUDENT' AND u.status='ACTIVE' AND u.deleted_at IS NULL"

class Decision(BaseModel):
    revision: int = Field(ge=1)
    approve: bool
    reason: str = Field(default='',max_length=500)

class AIReviewRequest(BaseModel):
    revision: Optional[int] = Field(default=None,ge=1)

class Answer(BaseModel):
    accept: bool
    share_login: bool = False

class InviteRequest(BaseModel):
    share_login: bool = False


class FeedbackRequest(BaseModel):
    rating: Literal['LIKE', 'DISLIKE']


def recommendation_signature(p):
    # Only matching inputs, not photographs or unrelated profile metadata.
    payload=[p['user_id'],p['about'],p['preferences'],p.get('_match_gender'),
             p.get('ai_moderation_consent'),p.get('consent_version')]
    return hashlib.sha256(json.dumps(payload,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode('utf-8')).hexdigest()


def recommendation_key(me,candidates):
    payload=['v725-1',ai.configured(),os.getenv('YANDEX_ROOMMATE_MODEL','yandexgpt-5.1'),recommendation_signature(me),
             sorted((p['user_id'],recommendation_signature(p)) for p in candidates)]
    return hashlib.sha256(json.dumps(payload,separators=(',',':')).encode('utf-8')).hexdigest()


def structured_preferences(profile):
    # Only structured living preferences are retained for future training; no free text or photos.
    value=profile.get('preferences') or {}
    if isinstance(value,str):
        try: value=json.loads(value)
        except (TypeError,ValueError): value={}
    if not isinstance(value,dict): value={}
    allowed=tuple(ai.OPTIONS.keys())+('match_fields',)
    return {key:value[key] for key in allowed if key in value}


def register(app, db_session, current_user):
    router=APIRouter(prefix='/api')
    def err(msg,code=400): raise HTTPException(code,msg)
    def student(u):
        if u['role']!='STUDENT' or not u.get('organization_id'): err('Раздел доступен студентам',403)
        return {'org':u['organization_id'],'uid':u['id'],'gender':u.get('gender')}
    def platform_admin(u):
        if u['role']!='PLATFORM_ADMIN' or u.get('platform_support_mode'): err('Раздел доступен только администратору платформы',403)
        return {'uid':u['id']}
    def one(db,sql,**args):
        result=db.execute(text(sql),args).mappings().first()
        return dict(result) if result else None
    def many(db,sql,**args): return [dict(r) for r in db.execute(text(sql),args).mappings()]
    def own(db,ctx):
        return one(db,f'''SELECT {PUBLIC},p.status,p.ai_result,p.ai_moderation_consent,
            p.moderation_reason,p.consent_at,p.consent_version,p.updated_at {JOIN}
            WHERE p.user_id=:uid AND p.organization_id=:org''',**ctx)
    def active(db,ctx,target):
        return one(db,f'''SELECT {PUBLIC} {JOIN} WHERE p.user_id=:target AND p.organization_id=:org
            AND u.gender=:gender AND {VISIBLE}''',org=ctx['org'],target=target,gender=ctx['gender'])
    def ensure_approved(db,ctx):
        if ctx.get('gender') not in ('MALE','FEMALE'):
            err('В учётной записи не указан корректный пол. Обратитесь к администратору организации.',403)
        me=active(db,ctx,ctx['uid'])
        if not me: err('Сначала опубликуйте анкету после модерации',403)
        return me
    def lock_users(db,ctx,other=None):
        # One order across edit, withdrawal, invitation and response transactions.
        db.execute(text('''SELECT id FROM dorm_booking.users WHERE organization_id=:org
            AND id IN (:uid,:other) ORDER BY id FOR UPDATE'''),{**ctx,'other':other or ctx['uid']})
    def pool(db,ctx):
        return many(db,f'''SELECT {PUBLIC},u.gender AS _match_gender {JOIN}
            WHERE p.organization_id=:org AND p.user_id<>:uid AND u.gender=:gender AND {VISIBLE}
            ORDER BY p.user_id''',**ctx)
    def invitations(db,ctx):
        return many(db,f'''SELECT i.id,i.sender_id,i.recipient_id,i.status,i.created_at,i.responded_at,
            p.user_id AS peer_id,p.first_name AS peer_name,p.revision AS peer_revision,
            CASE WHEN i.status='ACCEPTED' AND i.sender_login_consent AND i.recipient_login_consent THEN u.login ELSE NULL END AS peer_login,
            CASE WHEN i.sender_id=:uid THEN i.sender_login_consent ELSE i.recipient_login_consent END AS own_login_consent
            FROM dorm_booking.roommate_invitations i JOIN dorm_booking.roommate_profiles p
            ON p.organization_id=i.organization_id AND p.user_id=CASE WHEN i.sender_id=:uid THEN i.recipient_id ELSE i.sender_id END
            JOIN dorm_booking.users u ON u.id=p.user_id AND u.organization_id=p.organization_id
            WHERE i.organization_id=:org AND (i.sender_id=:uid OR i.recipient_id=:uid)
              AND u.gender=:gender AND {VISIBLE}
            ORDER BY i.created_at DESC,i.id DESC''',**ctx)

    @router.get('/roommates/summary')
    def summary(db:Session=Depends(db_session),u:dict=Depends(current_user)):
        ctx=student(u)
        me=own(db,ctx)
        pending=sum(i['status']=='PENDING' and i['recipient_id']==ctx['uid'] for i in invitations(db,ctx)) if me and me['status']=='APPROVED' else 0
        return {'status':me['status'] if me else None,'incoming':pending}

    @router.get('/roommates/me')
    def my_profile(db:Session=Depends(db_session),u:dict=Depends(current_user)):
        ctx=student(u)
        return {'profile':own(db,ctx),'account':{'first_name':u['first_name'],'faculty':u.get('faculty'),'course_number':u.get('course_number')},
                'options':ai.OPTIONS,'consent_version':CONSENT_VERSION,'ai_available':ai.configured()}

    @router.post('/roommates/me')
    def submit(about:str=Form(...,min_length=10,max_length=3000),preferences:str=Form(...,max_length=4000),
               consent:bool=Form(...),consent_version:str=Form(...),responsibility:bool=Form(False),
               remove_photo:bool=Form(False),photo:Optional[UploadFile]=File(None),
               db:Session=Depends(db_session),u:dict=Depends(current_user)):
        ctx=student(u)
        if not consent or not responsibility or consent_version!=CONSENT_VERSION: err('Подтвердите согласие и ответственность за введённые данные')
        ai_consent=True  # Explicit combined consent v3 includes text processing by the provider.
        about=about.strip()
        if len(about)<10: err('Расскажите о себе не менее чем в 10 символах')
        try: p=json.loads(preferences)
        except (ValueError,TypeError): err('Некорректные бытовые предпочтения')
        if not ai.preferences_valid(p): err('Заполните все бытовые предпочтения и выберите до пяти интересов')
        image=None
        if photo:
            try: image=ai.clean_photo(photo.file.read(6*1024*1024+1))
            except ValueError as exc: err(str(exc))
        lock_users(db,ctx)
        previous=one(db,'''SELECT photo,photo_key,updated_at,ai_review,ai_reviewed_at,ai_moderation_consent,consent_version FROM dorm_booking.roommate_profiles WHERE user_id=:uid AND organization_id=:org''',**ctx)
        if previous and one(db,'''SELECT now()-updated_at < interval '20 seconds' AS recent FROM dorm_booking.roommate_profiles WHERE user_id=:uid AND organization_id=:org''',**ctx)['recent']:
            err('Повторите отправку чуть позже',429)
        old_key=previous.get('photo_key') if previous else None
        new_key=old_key if not remove_photo else None
        legacy=previous.get('photo') if previous and not remove_photo and not photo else None
        uploaded=None
        if image is not None or (legacy is not None and not new_key):
            try:
                uploaded=s3_storage.roommate_new_key(ctx['org'])
                s3_storage.roommate_put(uploaded,image if image is not None else bytes(legacy))
            except Exception:
                try:
                    if uploaded: s3_storage.roommate_delete(uploaded)
                except Exception: pass
                logging.getLogger(__name__).exception('Roommate photo storage failed')
                err('Не удалось сохранить фотографию: '+('локальное хранилище' if uploaded and uploaded.startswith('local/') else 'S3' if uploaded else 'проверьте настройки хранилища'),503)
            new_key=uploaded
        # Saving a profile must never trigger a paid AI moderation request.
        # Reuse a valid result only when it belongs to this exact unchanged text;
        # otherwise mark the profile for manual moderation and leave AI review to
        # the explicit administrator action (/platform/roommates/{id}/ai-review).
        cached=previous.get('ai_review') if previous and previous.get('ai_moderation_consent') and previous.get('consent_version') in AI_CONSENT_VERSIONS else None
        if ai_consent and ai.valid_review(cached,about) and previous.get('ai_reviewed_at'):
            review=cached
            reviewed_at=previous['ai_reviewed_at']
            result=ai.moderation_result(about,True,review)
        else:
            result,review,reviewed_at='MANUAL',None,None
        try:
            db.execute(text('''INSERT INTO dorm_booking.roommate_profiles
                (user_id,organization_id,first_name,faculty,course_number,about,preferences,photo_key,consent_version,ai_moderation_consent,ai_result,ai_review,ai_reviewed_at)
                VALUES (:uid,:org,:name,:faculty,:course,:about,CAST(:prefs AS jsonb),:photo_key,:version,:ai_consent,:ai_result,CAST(:ai_review AS jsonb),:ai_reviewed_at)
                ON CONFLICT (user_id) DO UPDATE SET first_name=EXCLUDED.first_name,faculty=EXCLUDED.faculty,course_number=EXCLUDED.course_number,
                about=EXCLUDED.about,preferences=EXCLUDED.preferences,photo=NULL,photo_key=EXCLUDED.photo_key,status='PENDING',revision=roommate_profiles.revision+1,
                consent_version=EXCLUDED.consent_version,consent_at=now(),ai_moderation_consent=EXCLUDED.ai_moderation_consent,
                ai_result=EXCLUDED.ai_result,ai_review=EXCLUDED.ai_review,ai_reviewed_at=EXCLUDED.ai_reviewed_at,moderation_reason=NULL,moderated_by=NULL,moderated_at=NULL,updated_at=now()'''),
                {**ctx,'name':u['first_name'],'faculty':u.get('faculty'),'course':u.get('course_number'),'about':about,'prefs':json.dumps(p,ensure_ascii=False),
                 'photo_key':new_key,'version':CONSENT_VERSION,'ai_consent':ai_consent,'ai_result':result,
                 'ai_review':json.dumps(review,ensure_ascii=False) if review else None,'ai_reviewed_at':reviewed_at})
            db.commit()
        except Exception:
            if uploaded:
                try: s3_storage.roommate_delete(uploaded)
                except Exception: logging.getLogger(__name__).warning('Roommate S3 cleanup failed')
            raise
        if old_key and old_key!=new_key:
            try: s3_storage.roommate_delete(old_key)
            except Exception: logging.getLogger(__name__).warning('Roommate S3 cleanup failed')
        return {'status':'PENDING','ai_result':result}

    @router.delete('/roommates/me')
    def withdraw(db:Session=Depends(db_session),u:dict=Depends(current_user)):
        ctx=student(u); lock_users(db,ctx)
        previous=one(db,'SELECT photo_key FROM dorm_booking.roommate_profiles WHERE user_id=:uid AND organization_id=:org',**ctx)
        db.execute(text('DELETE FROM dorm_booking.roommate_profiles WHERE user_id=:uid AND organization_id=:org'),ctx)
        db.commit()
        if previous and previous.get('photo_key'):
            try: s3_storage.roommate_delete(previous['photo_key'])
            except Exception: logging.getLogger(__name__).warning('Roommate S3 cleanup failed')
        return {'ok':True}

    @router.get('/roommates/people')
    def people(q:str='',schedule:str='',offset:int=0,db:Session=Depends(db_session),u:dict=Depends(current_user),
               quiet:str='',cleanliness:str='',study:str='',guests:str='',interest:str=''):
        ctx=student(u); me=ensure_approved(db,ctx)
        filters={'schedule':schedule,'quiet':quiet,'cleanliness':cleanliness,'study':study,'guests':guests}
        if offset<0 or offset>1000000 or len(q)>100 or any(v and v not in ai.OPTIONS[k] for k,v in filters.items()) or (interest and interest not in ai.OPTIONS['interests']): err('Некорректный фильтр')
        vals={'%','_','\\'}
        pattern='%'+''.join('\\'+c if c in vals else c for c in q.strip())+'%'
        criteria=f'''{JOIN} WHERE p.organization_id=:org AND p.user_id<>:uid
            AND u.gender=:gender AND {VISIBLE}
            AND (:q='' OR p.first_name ILIKE :pattern OR p.faculty ILIKE :pattern OR p.about ILIKE :pattern OR p.preferences::text ILIKE :pattern)
            AND (:schedule='' OR p.preferences->>'schedule'=:schedule)'''
        args={**ctx,'q':q.strip(),'pattern':pattern,'schedule':schedule}
        for field in ('quiet','cleanliness','study','guests'):
            if filters[field]:
                criteria += f" AND p.preferences->>'{field}'=:filter_{field}"
                args[f'filter_{field}']=filters[field]
        if interest:
            criteria += " AND EXISTS (SELECT 1 FROM jsonb_array_elements_text(COALESCE(p.preferences->'interests','[]'::jsonb)) AS selected_interest(value) WHERE selected_interest.value=:filter_interest)"
            args['filter_interest']=interest
        preferences=me.get('preferences') or {}
        if isinstance(preferences,str):
            try: preferences=json.loads(preferences)
            except (TypeError,ValueError): preferences={}
        for field in preferences.get('match_fields',[]) if isinstance(preferences,dict) else []:
            if field in ('schedule','quiet','cleanliness','study','guests'):
                criteria += f" AND p.preferences->>'{field}'=:match_{field}"
                args[f'match_{field}']=preferences.get(field)
            elif field=='interests':
                criteria += " AND EXISTS (SELECT 1 FROM jsonb_array_elements_text(COALESCE(p.preferences->'interests','[]'::jsonb)) AS candidate_interest(value) WHERE candidate_interest.value=ANY(CAST(:match_interests AS text[])))"
                args['match_interests']=preferences.get('interests') or []
        total=one(db,'SELECT count(*) AS n '+criteria,**args)['n']
        items=many(db,f'SELECT {PUBLIC} '+criteria+' ORDER BY p.user_id LIMIT 24 OFFSET :offset',**args,offset=offset)
        return {'items':items,'total':total}

    @router.get('/roommates/people/{target}')
    def detail(target:int,db:Session=Depends(db_session),u:dict=Depends(current_user)):
        ctx=student(u); ensure_approved(db,ctx)
        found=active(db,ctx,target)
        if not found or target==ctx['uid']: err('Анкета недоступна',404)
        # Count one view per viewer/target within 30 minutes to avoid refresh inflation.
        db.execute(text("""INSERT INTO dorm_booking.roommate_activity_events
            (organization_id,actor_user_id,target_user_id,event_type)
            SELECT :org,:uid,:target,'PROFILE_VIEW'
            WHERE NOT EXISTS (SELECT 1 FROM dorm_booking.roommate_activity_events e
                WHERE e.organization_id=:org AND e.actor_user_id=:uid AND e.target_user_id=:target
                  AND e.event_type='PROFILE_VIEW' AND e.created_at>now()-interval '30 minutes')"""),
            {**ctx,'target':target})
        db.commit()
        return found

    @router.get('/roommates/photos/{target}')
    def photo_view(target:int,db:Session=Depends(db_session),u:dict=Depends(current_user)):
        if u['role']=='PLATFORM_ADMIN':
            platform_admin(u)
            item=one(db,f'''SELECT p.photo,p.photo_key {JOIN} WHERE p.user_id=:target AND (p.photo_key IS NOT NULL OR p.photo IS NOT NULL)
                AND u.role='STUDENT' AND u.status='ACTIVE' AND u.deleted_at IS NULL''',target=target)
        else:
            ctx=student(u)
            if target!=ctx['uid']: ensure_approved(db,ctx); condition=' AND u.gender=:gender AND '+VISIBLE
            else: condition=''
            item=one(db,f'''SELECT p.photo,p.photo_key {JOIN} WHERE p.user_id=:target AND p.organization_id=:org AND (p.photo_key IS NOT NULL OR p.photo IS NOT NULL)'''+condition,org=ctx['org'],target=target,gender=ctx['gender'])
        if not item: err('Фотография недоступна',404)
        try: payload=s3_storage.roommate_read(item['photo_key']) if item.get('photo_key') else bytes(item['photo'])
        except Exception: err('Фотография временно недоступна',503)
        return Response(content=payload,media_type='image/jpeg',headers={'Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff','Vary':'Cookie'})

    def recommendation_inputs(db,ctx):
        me=ensure_approved(db,ctx)
        candidates=pool(db,ctx)
        consent_rows=many(db,'''SELECT user_id,ai_moderation_consent,consent_version FROM dorm_booking.roommate_profiles WHERE organization_id=:org''',org=ctx['org'])
        consent_map={x['user_id']:x for x in consent_rows}
        me={**me,**consent_map.get(me['user_id'],{}),'_match_gender':ctx['gender']}
        existing={i['peer_id'] for i in invitations(db,ctx)}
        candidates=[{**p,**consent_map.get(p['user_id'],{})} for p in candidates if p['user_id'] not in existing]
        preferences=me.get('preferences') or {}
        if isinstance(preferences,str):
            try: preferences=json.loads(preferences)
            except (TypeError,ValueError): preferences={}
        strict_fields=preferences.get('match_fields',[]) if isinstance(preferences,dict) else []
        if strict_fields:
            def matches(candidate):
                candidate_preferences=candidate.get('preferences') or {}
                if isinstance(candidate_preferences,str):
                    try: candidate_preferences=json.loads(candidate_preferences)
                    except (TypeError,ValueError): candidate_preferences={}
                for field in strict_fields:
                    if field=='interests':
                        if not set(preferences.get('interests') or []) & set(candidate_preferences.get('interests') or []):
                            return False
                    elif candidate_preferences.get(field)!=preferences.get(field):
                        return False
                return True
            candidates=[candidate for candidate in candidates if matches(candidate)]
        return me,candidates

    def saved_recommendations(row,me,candidates,db=None,ctx=None):
        if not row or row['owner_signature']!=recommendation_signature(me): return None
        available={p['user_id']:p for p in candidates}
        items=[]
        for entry in row['results']:
            p=available.get(entry['id'])
            if p and recommendation_signature(p)==entry['signature']:
                # Return only the fields already exposed by PUBLIC, not consent metadata.
                items.append({k:v for k,v in p.items() if k not in ('ai_moderation_consent','consent_version','_match_gender')})
                # Old or local results have no AI score. Explanations remain private in JSONB.
                score=entry.get('compatibility')
                if row['mode']=='YANDEX_RAG' and type(score) is int and 0<=score<=100:
                    items[-1]['compatibility']=score
        return {'items':items,'mode':row['mode'],'eligible_count':len(candidates),'saved_at':row['created_at'],
                'recommendation_id':row.get('id'),'feedback':('LIKE' if row.get('response_rating')==1 else 'DISLIKE' if row.get('response_rating')==-1 else None),'cached':True,'outdated':row['input_key']!=recommendation_key(me,candidates)}

    @router.get('/roommates/recommendations')
    def recommendation_history(db:Session=Depends(db_session),u:dict=Depends(current_user)):
        ctx=student(u); me,candidates=recommendation_inputs(db,ctx)
        row=one(db,'''SELECT input_key,owner_signature,results,mode,created_at,id,response_rating FROM dorm_booking.roommate_recommendation_history
            WHERE user_id=:uid AND organization_id=:org AND owner_signature=:signature
            ORDER BY last_used_at DESC,id DESC LIMIT 1''',**ctx,signature=recommendation_signature(me))
        return saved_recommendations(row,me,candidates,db,ctx)

    @router.post('/roommates/recommendations')
    def recommendations(db:Session=Depends(db_session),u:dict=Depends(current_user)):
        ctx=student(u); lock_users(db,ctx); me,candidates=recommendation_inputs(db,ctx)
        key=recommendation_key(me,candidates)
        # Keep the owner lock through saving; simultaneous requests reuse the committed result.
        row=one(db,'''SELECT input_key,owner_signature,results,mode,created_at,id,response_rating FROM dorm_booking.roommate_recommendation_history
            WHERE user_id=:uid AND organization_id=:org AND input_key=:key''',**ctx,key=key)
        if row:
            db.execute(text('UPDATE dorm_booking.roommate_recommendation_history SET last_used_at=now() WHERE user_id=:uid AND organization_id=:org AND input_key=:key'),{**ctx,'key':key})
            db.commit()
            return saved_recommendations(row,me,candidates,db,ctx)
        reserved=one(db,'''UPDATE dorm_booking.roommate_profiles SET last_recommendation_at=now()
            WHERE user_id=:uid AND organization_id=:org AND (last_recommendation_at IS NULL OR last_recommendation_at<now()-interval '30 seconds') RETURNING user_id''',**ctx)
        if not reserved: err('Новый подбор доступен через 30 секунд',429)
        selected,mode=ai.recommend(me,candidates)
        current,current_candidates=recommendation_inputs(db,ctx)
        if recommendation_signature(current)!=recommendation_signature(me): err('Анкета изменилась. Повторите подбор',409)
        entries=[]
        for p in selected:
            entry={'id':p['user_id'],'signature':recommendation_signature(p)}
            if mode=='YANDEX_RAG' and 'compatibility' in p and 'ai_comment' in p:
                entry.update(compatibility=p['compatibility'],ai_comment=p['ai_comment'],
                             model=os.getenv('YANDEX_ROOMMATE_MODEL','yandexgpt-5.1'))
            entries.append(entry)
        row=one(db,'''INSERT INTO dorm_booking.roommate_recommendation_history
            (user_id,organization_id,input_key,owner_signature,results,mode)
            VALUES (:uid,:org,:key,:signature,CAST(:results AS jsonb),:mode)
            RETURNING input_key,owner_signature,results,mode,created_at,id,response_rating''',**ctx,key=key,signature=recommendation_signature(me),results=json.dumps(entries),mode=mode)
        db.execute(text('''DELETE FROM dorm_booking.roommate_recommendation_history WHERE user_id=:uid AND organization_id=:org
            AND response_rating IS NULL AND id NOT IN (SELECT id FROM dorm_booking.roommate_recommendation_history WHERE user_id=:uid AND organization_id=:org ORDER BY last_used_at DESC,id DESC LIMIT 20)'''),ctx)
        db.execute(text("""INSERT INTO dorm_booking.roommate_activity_events
            (organization_id,actor_user_id,event_type) VALUES (:org,:uid,'RECOMMENDATION_SEARCH')"""),ctx)
        result=saved_recommendations(row,current,current_candidates,db,ctx)
        db.commit()
        return {**result,'cached':False}

    @router.post('/roommates/recommendations/{recommendation_id}/feedback')
    def recommendation_feedback(recommendation_id:int,body:FeedbackRequest,
                                db:Session=Depends(db_session),u:dict=Depends(current_user)):
        ctx=student(u);lock_users(db,ctx)
        ensure_approved(db,ctx)
        # Exactly one rating per saved response; no candidate-level labels.
        updated=one(db,"""UPDATE dorm_booking.roommate_recommendation_history
          SET response_rating=:rating,response_rated_at=now()
          WHERE id=:id AND user_id=:uid AND organization_id=:org
          RETURNING id""",**ctx,id=recommendation_id,rating=1 if body.rating=='LIKE' else -1)
        if not updated: err('Подбор не найден или больше недоступен',404)
        db.commit()
        return {'ok':True,'rating':body.rating,'recommendation_id':recommendation_id}

    @router.get('/roommates/invitations')
    def my_invites(db:Session=Depends(db_session),u:dict=Depends(current_user)):
        ctx=student(u); ensure_approved(db,ctx)
        return invitations(db,ctx)

    @router.post('/roommates/invitations/{target}')
    def invite(target:int,body:Optional[InviteRequest]=None,db:Session=Depends(db_session),u:dict=Depends(current_user)):
        ctx=student(u)
        if target==ctx['uid']: err('Нельзя пригласить себя')
        lock_users(db,ctx,target); ensure_approved(db,ctx)
        if not active(db,ctx,target): err('Анкета недоступна',404)
        n=one(db,'''SELECT count(*) AS n FROM dorm_booking.roommate_invitations WHERE sender_id=:uid AND organization_id=:org AND created_at>now()-interval '1 day' ''',**ctx)['n']
        if n>=10: err('Не более 10 приглашений в сутки',429)
        added=one(db,'''INSERT INTO dorm_booking.roommate_invitations(organization_id,sender_id,recipient_id,sender_login_consent)
            VALUES (:org,:uid,:target,:share) ON CONFLICT DO NOTHING RETURNING id''',**ctx,target=target,share=bool(body and body.share_login))
        if not added: err('Приглашение между вами уже существует. Проверьте входящие и исходящие',409)
        db.commit(); return added

    @router.post('/roommates/invitations/{invitation_id}/answer')
    def answer(invitation_id:int,body:Answer,db:Session=Depends(db_session),u:dict=Depends(current_user)):
        ctx=student(u)
        invite=one(db,'''SELECT sender_id FROM dorm_booking.roommate_invitations WHERE id=:id AND recipient_id=:uid AND organization_id=:org''',**ctx,id=invitation_id)
        if not invite: err('Приглашение не найдено',404)
        lock_users(db,ctx,invite['sender_id']); ensure_approved(db,ctx)
        if not active(db,ctx,invite['sender_id']): err('Анкета отправителя недоступна',409)
        updated=one(db,'''UPDATE dorm_booking.roommate_invitations SET status=:status,responded_at=now(),recipient_login_consent=:share
            WHERE id=:id AND recipient_id=:uid AND organization_id=:org AND status='PENDING' RETURNING id''',**ctx,id=invitation_id,status='ACCEPTED' if body.accept else 'DECLINED',share=body.accept and body.share_login)
        if not updated: err('Приглашение уже рассмотрено',409)
        db.commit(); return {'ok':True}

    @router.post('/roommates/invitations/{invitation_id}/share-login')
    def share_login(invitation_id:int,db:Session=Depends(db_session),u:dict=Depends(current_user)):
        ctx=student(u); ensure_approved(db,ctx)
        updated=one(db,'''UPDATE dorm_booking.roommate_invitations SET
            sender_login_consent=CASE WHEN sender_id=:uid THEN true ELSE sender_login_consent END,
            recipient_login_consent=CASE WHEN recipient_id=:uid THEN true ELSE recipient_login_consent END
            WHERE id=:id AND organization_id=:org AND status='ACCEPTED' AND (sender_id=:uid OR recipient_id=:uid)
            RETURNING id''',**ctx,id=invitation_id)
        if not updated: err('Взаимное согласие недоступно',409)
        db.commit(); return {'ok':True}

    @router.post('/roommates/invitations/{invitation_id}/cancel')
    def cancel(invitation_id:int,db:Session=Depends(db_session),u:dict=Depends(current_user)):
        ctx=student(u)
        updated=one(db,'''UPDATE dorm_booking.roommate_invitations SET status='CANCELLED',responded_at=now()
            WHERE id=:id AND organization_id=:org AND ((sender_id=:uid AND status='PENDING') OR ((sender_id=:uid OR recipient_id=:uid) AND status='ACCEPTED')) RETURNING id''',**ctx,id=invitation_id)
        if not updated: err('Приглашение недоступно',409)
        db.commit(); return {'ok':True}

    @router.get('/platform/roommates/metrics')
    def platform_roommate_metrics(db:Session=Depends(db_session),u:dict=Depends(current_user)):
        platform_admin(u)
        profiles=one(db,'''SELECT
            count(*) AS total_profiles,
            count(*) FILTER (WHERE p.status='PENDING') AS pending_profiles,
            count(*) FILTER (WHERE p.status='APPROVED') AS published_profiles,
            count(*) FILTER (WHERE p.status='REJECTED') AS rejected_profiles,
            count(*) FILTER (WHERE p.status='PENDING' AND p.ai_moderation_consent AND p.consent_version IN ('roommates-v2', :version)
                AND (p.ai_review IS NULL OR p.ai_reviewed_at IS NULL)) AS pending_ai_profiles
            FROM dorm_booking.roommate_profiles p
            JOIN dorm_booking.users u ON u.id=p.user_id AND u.organization_id=p.organization_id
            WHERE u.role='STUDENT' AND u.status='ACTIVE' AND u.deleted_at IS NULL''',version=CONSENT_VERSION)
        events=one(db,'''SELECT
            count(*) FILTER (WHERE event_type='PROFILE_VIEW') AS profile_views_30d,
            count(*) FILTER (WHERE event_type='RECOMMENDATION_SEARCH') AS recommendation_searches_30d,
            count(DISTINCT actor_user_id) AS active_users_30d
            FROM dorm_booking.roommate_activity_events WHERE created_at>=now()-interval '30 days' ''')
        invites=one(db,'''SELECT
            count(*) FILTER (WHERE created_at>=now()-interval '30 days') AS invitations_30d,
            count(*) FILTER (WHERE status='ACCEPTED') AS mutual_agreements,
            count(*) FILTER (WHERE created_at>=now()-interval '30 days' AND responded_at IS NOT NULL) AS answered_30d,
            count(*) FILTER (WHERE created_at>=now()-interval '30 days' AND status='ACCEPTED') AS accepted_30d
            FROM dorm_booking.roommate_invitations''')
        organizations=many(db,'''SELECT o.id,o.short_name,o.name,
            count(p.user_id) FILTER (WHERE p.status='APPROVED' AND u.id IS NOT NULL) AS published_profiles,
            count(p.user_id) FILTER (WHERE p.status='PENDING' AND u.id IS NOT NULL) AS pending_profiles
            FROM dorm_booking.organizations o
            LEFT JOIN dorm_booking.roommate_profiles p ON p.organization_id=o.id
            LEFT JOIN dorm_booking.users u ON u.id=p.user_id AND u.organization_id=p.organization_id
                AND u.role='STUDENT' AND u.status='ACTIVE' AND u.deleted_at IS NULL
            WHERE o.status<>'ARCHIVED' AND o.organization_type='UNIVERSITY'
            GROUP BY o.id,o.short_name,o.name
            ORDER BY published_profiles DESC,pending_profiles DESC,o.short_name''')
        answered=int(invites['answered_30d'] or 0); total=int(invites['invitations_30d'] or 0)
        return {**profiles,**events,**invites,
            'response_rate_30d':round(answered*100/total,1) if total else 0,
            'acceptance_rate_30d':round(int(invites['accepted_30d'] or 0)*100/answered,1) if answered else 0,
            'organizations':organizations}

    @router.get('/platform/roommates')
    def moderation(status:str='PENDING',organization_id:Optional[int]=None,db:Session=Depends(db_session),u:dict=Depends(current_user)):
        platform_admin(u)
        if status not in ('PENDING','APPROVED','REJECTED','ALL'): err('Некорректный статус')
        if organization_id is not None and organization_id<1: err('Некорректная организация')
        # Do not bind an untyped NULL in an IS NULL expression: psycopg 3 / PostgreSQL
        # cannot infer its type (SQLSTATE 42P08/42P18). Omit the optional predicate entirely.
        params = {}
        status_filter = 'WHERE TRUE'
        if status != 'ALL':
            params['status'] = status
            status_filter = 'WHERE p.status=:status'
        organization_filter = ''
        if organization_id is not None:
            organization_filter = ' AND p.organization_id=:organization_id'
            params['organization_id'] = organization_id
        items=many(db,f'''SELECT {PUBLIC},p.organization_id,p.ai_result,p.status,p.updated_at,p.moderation_reason,
            p.ai_review,p.ai_reviewed_at,p.ai_moderation_consent,p.consent_version,
            o.short_name AS organization_short_name,o.name AS organization_name
            {JOIN} JOIN dorm_booking.organizations o ON o.id=p.organization_id
            {status_filter}{organization_filter}
              AND u.role='STUDENT' AND u.status='ACTIVE' AND u.deleted_at IS NULL
            ORDER BY p.updated_at,p.user_id''',**params)
        for p in items:
            has_consent=p.pop('ai_moderation_consent')
            version=p.pop('consent_version',None)
            valid=bool(has_consent and version in AI_CONSENT_VERSIONS and p['ai_reviewed_at'] and ai.valid_review(p['ai_review'],p['about']))
            if not valid:
                p['ai_review']=None; p['ai_reviewed_at']=None
            p['can_ai_review']=bool(has_consent and version in AI_CONSENT_VERSIONS)
            p['needs_ai_review']=bool(p['status']=='PENDING' and p['can_ai_review'] and not valid)
        return items

    @router.post('/platform/roommates/{target}/ai-review')
    def review_ai(target:int,body:Optional[AIReviewRequest]=None,db:Session=Depends(db_session),u:dict=Depends(current_user)):
        ctx=platform_admin(u)
        # Lock by globally unique user id so simultaneous admins cannot duplicate a provider request.
        db.execute(text('SELECT id FROM dorm_booking.users WHERE id=:target FOR UPDATE'),{'target':target})
        p=one(db,'''SELECT p.about,p.organization_id,p.revision,p.status,p.ai_result,p.ai_review,p.ai_reviewed_at,p.ai_moderation_consent,p.consent_version
            FROM dorm_booking.roommate_profiles p JOIN dorm_booking.users u ON u.id=p.user_id AND u.organization_id=p.organization_id
            WHERE p.user_id=:target AND u.status='ACTIVE' AND u.role='STUDENT' AND u.deleted_at IS NULL''',target=target)
        if not p: err('Анкета недоступна',404)
        if body and body.revision is not None and body.revision!=p['revision']: err('Анкета изменилась. Обновите список',409)
        if not p['ai_moderation_consent'] or p['consent_version'] not in AI_CONSENT_VERSIONS: err('Нет актуального согласия на ИИ-проверку')
        if p['ai_reviewed_at'] and ai.valid_review(p['ai_review'],p['about']):
            response={'ai_result':ai.moderation_result(p['about'],True,p['ai_review']),
                      'ai_review':p['ai_review'],'ai_reviewed_at':p['ai_reviewed_at'],'cached':True,'revision':p['revision']}
            db.commit(); return response
        if p['status']!='PENDING': err('Анкета уже рассмотрена',409)
        if not ai.configured(): err('Yandex AI Studio не настроен',503)
        try:
            result,review=ai.review_text(p['about'],True)
        except ai.AIProviderError as exc:
            err(str(exc),502)
        if not review: err('YandexGPT не вернул корректный результат. Проверьте настройки модели и повторите запрос.',502)
        saved=one(db,'''UPDATE dorm_booking.roommate_profiles SET ai_result=:result,ai_review=CAST(:review AS jsonb),ai_reviewed_at=now()
            WHERE user_id=:target AND organization_id=:org AND revision=:rev AND status='PENDING'
            RETURNING ai_reviewed_at''',target=target,org=p['organization_id'],rev=p['revision'],result=result,review=json.dumps(review,ensure_ascii=False))
        if not saved: err('Анкета изменилась',409)
        db.commit(); return {'ai_result':result,'ai_review':review,'ai_reviewed_at':saved['ai_reviewed_at'],'cached':False,'revision':p['revision']}

    @router.post('/platform/roommates/{target}/decision')
    def moderate(target:int,body:Decision,db:Session=Depends(db_session),u:dict=Depends(current_user)):
        ctx=platform_admin(u); reason=body.reason.strip()
        if not body.approve and not reason: err('Укажите причину отклонения')
        db.execute(text('SELECT id FROM dorm_booking.users WHERE id=:target FOR UPDATE'),{'target':target})
        result=one(db,'''UPDATE dorm_booking.roommate_profiles p SET status=:status,moderation_reason=:reason,
            moderated_by=:uid,moderated_at=now() WHERE p.user_id=:target AND p.revision=:revision
            AND (p.status='PENDING' OR (p.status='APPROVED' AND :status='REJECTED'))
            AND EXISTS(SELECT 1 FROM dorm_booking.users u WHERE u.id=p.user_id AND u.organization_id=p.organization_id AND u.role='STUDENT' AND u.status='ACTIVE' AND u.deleted_at IS NULL)
            RETURNING p.user_id''',uid=ctx['uid'],target=target,revision=body.revision,status='APPROVED' if body.approve else 'REJECTED',reason=reason or None)
        if not result: err('Анкета изменилась или уже рассмотрена. Обновите список',409)
        db.commit(); return {'ok':True}

    app.include_router(router)

"""1C snapshot reconciliation; no shadow occupancy flags."""
from collections import defaultdict
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
import re


def norm(v):
    return re.sub(r'\s+', '', str(v or '')).casefold()


def ident(v, name):
    try:
        x = Decimal(str(v).strip())
        if not x.is_finite() or x != x.to_integral_value() or x <= 0:
            raise ValueError()
        return int(x)
    except (InvalidOperation, ValueError, TypeError):
        raise ValueError(f'{name}: требуется положительный целый ID')


def day(v):
    if isinstance(v, datetime): return v.date()
    if isinstance(v, date): return v
    for fmt in ('%d.%m.%Y', '%Y-%m-%d'):
        try: return datetime.strptime(str(v).strip(), fmt).date()
        except ValueError: pass
    raise ValueError('Некорректная дата периода')


def money(v):
    try:
        x = Decimal(str(v).replace(' ', '').replace(',', '.'))
        if not x.is_finite() or x < 0 or x > Decimal('9999999999.99') or x != x.quantize(Decimal('.01')): raise ValueError()
        return str(x.quantize(Decimal('.01')))
    except (InvalidOperation, ValueError): raise ValueError('Некорректная стоимость тарифа')


def parse_book(book, limit=5000):
    required = ('Реестр проживающих', 'Матрица тарифов')
    if not all(x in book.sheetnames for x in required):
        raise ValueError('Нужны оба листа 1С: «Реестр проживающих» и «Матрица тарифов»')
    def read_sheet(name, anchors):
        pre = []
        for i, r in enumerate(book[name].values, 1):
            if i <= 25 and all(any(norm(v)==norm(k) for v in r) for k in anchors):
                header = r; break
            pre.extend(str(v) for v in r if v and ('Период:' in str(v) or 'Отбор:' in str(v) or 'Не равно' in str(v) or 'Массив статусов' in str(v)))
            if i >= 25: raise ValueError(f'{name}: не найдены заголовки')
        else: raise ValueError(f'{name}: пустой лист')
        start = i
        if book[name].max_row and book[name].max_row-start > limit: raise ValueError(f'{name}: превышен лимит строк {limit}')
        return header, start, pre, [(j, r) for j,r in enumerate(book[name].iter_rows(min_row=start+1, values_only=True),start+1) if any(v is not None and str(v).strip() for v in r)]
    rh, ri, rp, rr = read_sheet(required[0], ('bed_id','user_id','Наниматель','Дата начала периода'))
    mh, mi, mp, mr = read_sheet(required[1], ('bed_id','Этаж','Комната','Койко-место','ID категории','ID здания'))
    def col(h,k,last=False):
        ix=[i for i,v in enumerate(h) if norm(v)==norm(k)]
        if not ix: raise ValueError(f'Отсутствует столбец «{k}»')
        return ix[-1] if last else ix[0]
    end_col = next((k for k in ('Дата окончания договора','Дата окончания периода') if any(norm(x)==norm(k) for x in rh)),None)
    if end_col is None: raise ValueError('Нет даты окончания договора/периода')
    rc = {k:col(rh,k) for k in ('bed_id','user_id','Наниматель','Логин','Дата начала периода',end_col,'Состояние единицы номерного фонда','Тариф','Договор')}
    mc = {k:col(mh,k,last=True) for k in ('bed_id','Этаж','Блок','Комната','Койко-место','Вместимость комнаты','ID категории','ID здания','ID тарифа','Наименование тарифа')}
    # Price columns in this report are a two-level header above the physical rows.
    price_header = next((r for r in book[required[1]].iter_rows(min_row=1,max_row=mi,values_only=True) if any(norm(v).startswith('бюджет') for v in r) and any(norm(v).startswith('контракт') for v in r)), None)
    if price_header is None: raise ValueError('Матрица тарифов: не найдены колонки бюджет/контракт')
    budget=next(i for i,v in enumerate(price_header) if norm(v).startswith('бюджет'))
    paid=next(i for i,v in enumerate(price_header) if norm(v).startswith('контракт'))
    residents={}; matrix={}; errors=[]; bad=set()
    def error(sheet,n,e): errors.append({'row':f'{sheet}: {n}', 'error':str(e)})
    for n,r in rr:
        bid=None
        try:
            get=lambda k:r[rc[k]]
            bid=ident(get('bed_id'),'bed_id')
            if bid in residents or bid in bad: raise ValueError('Повтор bed_id')
            tenant=str(get('Наниматель') or '').strip()
            if not tenant:
                if get('user_id') or get('Логин'): raise ValueError('Наниматель пуст, но указан пользователь')
                residents[bid]={'row':n,'tenant':None}; continue
            start,end=day(get('Дата начала периода')),day(get(end_col))
            if end<=start: raise ValueError('Окончание должно быть позже начала')
            residents[bid]={'row':n,'tenant':tenant,'user_id':ident(get('user_id'),'user_id'),'login':str(get('Логин') or '').strip(),'start':start.isoformat(),'end':end.isoformat(),'state':str(get('Состояние единицы номерного фонда') or ''),'contract':str(get('Договор') or ''),'amount':money(get('Тариф')) if get('Тариф') is not None else None}
        except (ValueError,IndexError) as e:
            if bid is not None: bad.add(bid)
            error(required[0],n,e)
    resident_users=defaultdict(list)
    for bid,r in residents.items():
        if r.get('tenant'): resident_users[r['user_id']].append(bid)
    for ids in resident_users.values():
        if len(ids)>1:
            for bid in ids: bad.add(bid); error(required[0],residents[bid]['row'],'Пользователь указан на нескольких местах')
    for n,r in mr:
        bid=None
        try:
            get=lambda k:r[mc[k]]
            bid=ident(get('bed_id'),'bed_id')
            if bid in matrix: raise ValueError('Повтор bed_id')
            block=str(get('Блок') or '').strip(); block='' if block in ('-','—') else block
            room=str(get('Комната') or '').strip(); bed=str(get('Койко-место') or '').strip()
            if not room or not bed: raise ValueError('Нет номера комнаты/места')
            matrix[bid]={'row':n,'building':ident(get('ID здания'),'ID здания'),'floor':ident(get('Этаж'),'Этаж'),'block':block,'room':room,'bed':bed,'capacity':ident(get('Вместимость комнаты'),'Вместимость'),'category':ident(get('ID категории'),'ID категории'),'tariff':ident(get('ID тарифа'),'ID тарифа'),'tariff_name':str(get('Наименование тарифа') or ''),'budget':money(r[budget]),'paid':money(r[paid]),'matrix_state':str(r[mc['Этаж']-1] or '').strip() if mc['Этаж']>0 and str(r[mc['Этаж']-1] or '').strip() in ('Свободно','МПК') else None}
        except (ValueError,IndexError) as e:
            if bid is not None: bad.add(bid)
            error(required[1],n,e)
    for bid in residents.keys()-matrix.keys():
        bad.add(bid); error(required[0],residents[bid]['row'],'bed_id отсутствует в матрице тарифов')
    if not matrix: raise ValueError('Матрица тарифов не содержит мест')
    # If a resident row cannot even be identified, absence cannot safely be inferred.
    absence_safe=not any(e['row'].startswith(required[0]) for e in errors)
    return {'matrix':matrix,'residents':residents,'bad':bad,'errors':errors,'absence_safe':absence_safe,'report_parameters':rp+mp}


def periods(rows,db,org,bed=None):
    data=rows(db,"""SELECT p.id,p.bed_id,p.period_type,p.check_in_date,p.check_out_date,p.existing_user_id,
        k.id AS booking_id,k.person_user_id,k.status AS booking_status,k.booking_mode,k.quota_slot_period_id,
        COALESCE(existing_user.login,booking_user.login) AS occupant_login,
        COALESCE(existing_user.role,booking_user.role) AS occupant_role
        FROM dorm_booking.bed_periods p LEFT JOIN dorm_booking.bookings k ON k.bed_period_id=p.id
          AND k.organization_id=p.organization_id AND k.status IN ('PENDING_ADMIN','CONFIRMED')
        LEFT JOIN dorm_booking.users existing_user ON existing_user.id=p.existing_user_id
        LEFT JOIN dorm_booking.users booking_user ON booking_user.id=k.person_user_id
        WHERE p.organization_id=:org AND p.status='ACTIVE'
          AND p.check_out_date>(now() AT TIME ZONE 'Europe/Moscow')::date
          AND (CAST(:bed AS bigint) IS NULL OR p.bed_id=:bed) ORDER BY p.id""",org=org,bed=bed)
    for p in data:
        p['check_in_date']=p['check_in_date'].isoformat(); p['check_out_date']=p['check_out_date'].isoformat()
    return data


def make_plan(db, org, data, rows, scalar, structure_plan):
    today=str(scalar(db,"SELECT (now() AT TIME ZONE 'Europe/Moscow')::date"))
    beds=rows(db,"""SELECT b.id,b.bed_number,b.status,b.tariff_id,r.id AS room_id,r.room_number,r.capacity,r.comfort_category_id,
        r.building_id,f.floor_number,bl.name AS block_name,bl.code AS block_code,bu.name AS building_name,
        ARRAY(SELECT l.tariff_id FROM dorm_booking.bed_tariff_links l WHERE l.organization_id=b.organization_id AND l.bed_id=b.id ORDER BY l.tariff_id) AS links,
        EXISTS(SELECT 1 FROM dorm_booking.quota_pool_beds pb JOIN dorm_booking.quota_pools qp ON qp.id=pb.pool_id WHERE pb.bed_id=b.id AND qp.status='ACTIVE') AS active_pool
        FROM dorm_booking.beds b JOIN dorm_booking.rooms r ON r.id=b.room_id AND r.organization_id=b.organization_id
        JOIN dorm_booking.floors f ON f.id=r.floor_id JOIN dorm_booking.buildings bu ON bu.id=r.building_id
        LEFT JOIN dorm_booking.blocks bl ON bl.id=r.block_id WHERE b.organization_id=:org""",org=org)
    users=rows(db,"SELECT id,login,last_name,first_name,middle_name,role,deleted_at FROM dorm_booking.users WHERE organization_id=:org",org=org)
    tariffs=rows(db,"SELECT id,amount,billing_unit,building_id,comfort_category_id,room_capacity,status,occupant_category,name FROM dorm_booking.tariffs WHERE organization_id=:org",org=org)
    byid={b['id']:b for b in beds}; usermap={u['id']:u for u in users}; tariffmap={t['id']:t for t in tariffs}
    ps=defaultdict(list)
    for p in periods(rows,db,org): ps[p['bed_id']].append(p)
    actions=[]; occupancy=[]; fields=[]; errors=list(data['errors']); missing=[]; seen=set(); new_rows=[]; pending_new={}; tariff_values=defaultdict(set); tariff_rows=defaultdict(list)
    def diff(target, label, field, old, new, n, action=None, note=''):
        item={'id':f'diff:{len(occupancy)}:{len(fields)}','row':n,'label':label,'field':field,'current_value':str(old),'excel_value':str(new),'note':note or 'Выберите для применения.'}
        if action:
            action.update(id=f'1c:{len(actions)}',label=label,applicable=True,selected_by_default=False,dependencies=action.get('dependencies',[]),row_numbers=[n]); actions.append(action); item['action_id']=action['id']
        target.append(item)
    def err(n,msg): errors.append({'row':n,'error':msg})
    def block_matches(b,m):
        if not m['block']: return not b['block_name'] and not b['block_code']
        return norm(m['block']) in {norm(b['block_name']),norm(b['block_code']),norm(str(b['block_name'] or '').removeprefix('Блок '))}
    def matches(b,m): return b['building_id']==m['building'] and b['floor_number']==m['floor'] and norm(b['room_number'])==norm(m['room']) and norm(b['bed_number'])==norm(m['bed']) and block_matches(b,m)
    for ext,m in data['matrix'].items():
        n=f"Матрица: {m['row']}"; r=data['residents'].get(ext); label=f"Здание {m['building']} · этаж {m['floor']} · комната {m['room']} · место {m['bed']}"
        if ext in data['bad']: continue
        if r and r.get('tenant') and m.get('matrix_state')=='Свободно':
            diff(fields,label,'Расхождение двух листов 1С','Матрица: Свободно','Реестр: наниматель указан',n,note='Приоритет имеет реестр проживающих; отметка матрицы не освобождает место.')
        b=byid.get(ext)
        if b and not matches(b,m): err(n,'bed_id не совпадает с расположением; проверьте идентификатор и структуру'); continue
        if not b:
            found=[x for x in beds if matches(x,m)]
            if len(found)>1: err(n,'Неоднозначное расположение места'); continue
            b=found[0] if found else None
        t=tariffmap.get(m['tariff']); valid_t=bool(t and t['status']=='ACTIVE' and t['building_id']==m['building'] and t['comfort_category_id']==m['category'] and t['room_capacity']==m['capacity'])
        if not valid_t: err(n,f"ID тарифа {m['tariff']}: не найден действующий тариф нужного здания, категории и вместимости")
        else:
            tariff_values[t['id']].update((m['budget'],m['paid'])); tariff_rows[t['id']].append(m['row'])
        if b:
            if b['id'] in seen: err(n,'Несколько строк 1С соответствуют одному месту'); continue
            seen.add(b['id']); label=f"{b['building_name']} · этаж {m['floor']} · комната {m['room']} · место {m['bed']}"
            if b['capacity']!=m['capacity'] or b['comfort_category_id']!=m['category']:
                diff(fields,label,'Вместимость / категория',f"{b['capacity']} / {b['comfort_category_id']}",f"{m['capacity']} / {m['category']}",n,note='Изменение структуры существующей комнаты требует отдельной проверки.'); valid_t=False
            if valid_t and t['id'] not in set(b['links'] or [])|{b['tariff_id']}:
                diff(fields,label,'Назначенный тариф',', '.join(map(str,b['links'] or [])) or b['tariff_id'],t['id'],n,{'type':'ONE_C_LINK','bed_id':b['id'],'tariff_id':t['id'],'expected_links':b['links'] or [],'expected_primary':b['tariff_id']})
        else:
            if not valid_t: continue
            new_rows.append((m['row'],{'building':str(m['building']),'floor':m['floor'],'block':m['block'],'room_number':m['room'],'bed_number':m['bed'],'capacity':m['capacity'],'category':str(m['category']),'tariff_id':m['tariff']})); pending_new[m['row']]=(ext,m,r,label)
            continue
        if b['status']=='ARCHIVED': err(n,'Место архивировано; восстановите вручную'); continue
        if not r and not data['absence_safe']: continue
        target=None
        if r and r.get('tenant'):
            u=usermap.get(r['user_id']); rn=f"Проживающие: {r['row']}"
            if not u or u['deleted_at'] or u['role'] not in ('STUDENT','GUEST') or not r['login'] or norm(u['login'])!=norm(r['login']): err(rn,'user_id и логин не соответствуют действующему пользователю организации'); continue
            db_name=' '.join(str(u.get(k) or '').strip() for k in ('last_name','first_name','middle_name')).strip()
            if norm(db_name)!=norm(r['tenant']): diff(fields,label,'ФИО нанимателя',db_name,r['tenant'],rn,note='ID и логин совпадают; ФИО не перезаписывается автоматически.')
            if r['end']>today:
                target={k:r[k] for k in ('user_id','start','end','contract')}
            if r.get('state','').startswith('Выведенное из эксплуатации'): diff(fields,label,'Состояние помещения','Проверьте статус',r['state'],rn,note='Не отключаем занятое место автоматически.')
        current=ps[b['id']]
        # Current residents absent from the external roster are released. Future bookings
        # not overlapping an incoming contract are not in the current-resident report.
        active=[p for p in current if p['period_type']!='MAINTENANCE' and (p['check_in_date']<=today or (target and p['check_in_date']<target['end'] and p['check_out_date']>target['start']))]
        same=[p for p in active if target and (p['existing_user_id'] or p['person_user_id'])==target['user_id']]
        unchanged=target and len(active)==1 and len(same)==1 and same[0]['check_in_date']==target['start'] and same[0]['check_out_date']==target['end'] and same[0]['booking_status']!='PENDING_ADMIN'
        if unchanged or (not target and not active): continue
        if target and any(p['period_type']=='MAINTENANCE' and p['check_in_date']<target['end'] and p['check_out_date']>target['start'] for p in current): err(n,'Договор пересекается с ремонтом'); continue
        if target and b['active_pool'] and not any(p['booking_id'] for p in same): err(n,'Место связано с активным пулом; сначала урегулируйте назначение'); continue
        old='; '.join(f"ID {p['existing_user_id'] or p['person_user_id']} · {p['check_in_date']} — {p['check_out_date']} · {p['booking_status'] or p['period_type']}" for p in active) or 'Свободно'
        new=f"{r['tenant']} · {target['start']} — {target['end']}" if target else 'Свободно'
        diff(occupancy,label,'Проживание / срок договора',old,new,f"Проживающие: {r['row']}" if r else n,{'type':'ONE_C_OCCUPANCY','bed_id':b['id'],'expected':current,'remove':[p['id'] for p in active if not same or p['id']!=same[0]['id']],'keep':same[0]['id'] if same else None,'target':target},'Подтверждение изменяет реальные периоды; конфликтующие заявки отменяются с сохранением истории.')
    if new_rows:
        sp=structure_plan(db,org,new_rows,False,{'building','floor','block','room_number','bed_number','capacity','category','tariff_id'})
        errors.extend({'row':f"Матрица: {e['row']}",'error':e['error']} for e in sp['row_errors'])
        for a in sp['actions']:
            a['selected_by_default']=False; actions.append(a)
            if a['type']=='ADD_BED':
                n=a['row_numbers'][0]; ext,m,r,label=pending_new[n]
                if r and r.get('tenant') and r['end']>today:
                    u=usermap.get(r['user_id'])
                    if not u or u['deleted_at'] or u['role'] not in ('STUDENT','GUEST') or norm(u['login'])!=norm(r['login']): err(f"Проживающие: {r['row']}",'Пользователь не найден; место не заселяется'); continue
                    diff(occupancy,label,'Проживание / срок договора','Место отсутствует',f"{r['tenant']} · {r['start']} — {r['end']}",f"Проживающие: {r['row']}",{'type':'ONE_C_OCCUPANCY','bed_action_id':a['id'],'expected':[],'remove':[],'keep':None,'target':{k:r[k] for k in ('user_id','start','end','contract')},'dependencies':[a['id']]})
    for tid,values in tariff_values.items():
        t=tariffmap[tid]; label=f"Тариф ID {tid} · {t['name'] or ''}"; n=f"Матрица: {tariff_rows[tid][0]} (+{len(tariff_rows[tid])-1})"
        if len(values)!=1: diff(fields,label,'Стоимость тарифа',t['amount'],', '.join(sorted(values)),n,note='Конфликт цен для одного ID тарифа. Исправьте матрицу или разделите тарифы в 1С.'); continue
        value=next(iter(values))
        if t['billing_unit']!='MONTH': diff(fields,label,'Единица оплаты',t['billing_unit'],'MONTH',n,note='Не подтверждена единица измерения исходной цены.'); continue
        if Decimal(value)!=Decimal(t['amount']): diff(fields,label,'Стоимость тарифа, ₽/мес.',t['amount'],value,n,{'type':'ONE_C_PRICE','tariff_id':tid,'expected':str(t['amount']),'target':value},'Изменение действует на все места и пулы этого тарифа; цены старых заявок сохраняются.')
    for b in beds:
        if b['id'] not in seen and b['status']!='ARCHIVED': missing.append({'id':b['id'],'label':f"{b['building_name']} · комната {b['room_number']} · место {b['bed_number']}",'status':b['status']})
    additions=sum(a['type'].startswith('ADD_') for a in actions)
    return {'source':'1C','actions':actions,'occupancy_differences':occupancy,'other_field_differences':fields,'row_errors':errors,'unmatched_current_beds':missing,'total_row_errors':len(errors),'total_occupancy_differences':len(occupancy),'total_other_field_differences':len(fields),'summary':{'total_differences':len(occupancy)+len(fields)+len(errors)+len(missing)+additions,'not_in_file':len(missing)},'warnings':[],'report_parameters':data['report_parameters'],'excel_rows':len(data['matrix'])}


def apply_actions(db,org,actor,batch,selected,created,rows,row,scalar,execute,fail,validate_tariffs):
    counts={'occupancy_updates':0,'tariff_updates':0,'cancelled_bookings':0,'changed_periods':0,'created_periods':0,'confirmed_bookings':0}
    work=[]
    for a in selected:
        if a['type']=='ONE_C_OCCUPANCY':
            bid=created.get(a['bed_action_id']) if a.get('bed_action_id') else a['bed_id']
            if not bid: fail('Не создано койко-место',409)
            b=row(db,'SELECT id,status FROM dorm_booking.beds WHERE organization_id=:org AND id=:id FOR UPDATE',org=org,id=bid)
            if not b or b['status']=='ARCHIVED' or periods(rows,db,org,bid)!=a['expected']:
                fail('Периоды или место изменились после сверки. Загрузите файл повторно.',409)
            work.append((a,bid))
    # Cancel conflicts first, so a move can release the old location and occupy the new one atomically.
    for a,bid in work:
        for p in a['expected']:
            if p['id'] not in a['remove']: continue
            if p['booking_id']:
                execute("""UPDATE dorm_booking.bookings SET status='CANCELLED',cancelled_at=now(),
                    cancelled_by_user_id=:actor,cancel_reason='Сверка с реестром 1С'
                    WHERE id=:id AND organization_id=:org AND status IN ('CONFIRMED','PENDING_ADMIN')""",actor=actor,id=p['booking_id'],org=org)
                counts['cancelled_bookings']+=1
            else:
                execute("UPDATE dorm_booking.bed_periods SET status='CANCELLED' WHERE id=:id AND organization_id=:org AND status='ACTIVE'",id=p['id'],org=org)
    # Change matching periods in place (including a linked quota period); otherwise record an actual resident.
    for a,bid in work:
        target=a['target']; keep=a['keep']
        if target:
            uid=target['user_id']; start=target['start']; end=target['end']
            user=row(db,"SELECT id,login,role FROM dorm_booking.users WHERE id=:uid AND organization_id=:org AND deleted_at IS NULL AND role IN ('STUDENT','GUEST') FOR UPDATE",uid=uid,org=org)
            if not user: fail('Пользователь больше не доступен',409)
            if scalar(db,"""SELECT EXISTS(SELECT 1 FROM dorm_booking.bed_periods p LEFT JOIN dorm_booking.bookings k
                ON k.bed_period_id=p.id AND k.organization_id=p.organization_id AND k.status IN ('PENDING_ADMIN','CONFIRMED')
                WHERE p.organization_id=:org AND p.status='ACTIVE' AND (p.existing_user_id=:uid OR k.person_user_id=:uid
                  OR (:role='STUDENT' AND (p.existing_user_id IN (SELECT id FROM dorm_booking.users WHERE organization_id=:org AND role='STUDENT' AND lower(login)=lower(:login))
                    OR k.person_user_id IN (SELECT id FROM dorm_booking.users WHERE organization_id=:org AND role='STUDENT' AND lower(login)=lower(:login)))))
                AND p.id<>COALESCE(CAST(:keep AS bigint),-1) AND p.check_in_date<CAST(:end AS date) AND p.check_out_date>CAST(:start AS date))
                OR EXISTS(SELECT 1 FROM dorm_booking.bookings k JOIN dorm_booking.quota_slot_periods q ON q.id=k.quota_slot_period_id
                WHERE k.organization_id=:org AND (k.person_user_id=:uid OR (:role='STUDENT' AND k.person_user_id IN (SELECT id FROM dorm_booking.users WHERE organization_id=:org AND role='STUDENT' AND lower(login)=lower(:login))))
                  AND k.bed_period_id IS NULL AND k.status IN ('PENDING_ADMIN','CONFIRMED') AND q.status='ACTIVE'
                AND q.check_in_date<CAST(:end AS date) AND q.check_out_date>CAST(:start AS date))""",org=org,uid=uid,role=user.get('role'),login=user.get('login') or '',keep=keep,start=start,end=end):
                fail('У нанимателя есть пересекающийся период на другом месте или в квоте. Выберите также освобождение прежнего места либо урегулируйте конфликт.',409)
            if keep:
                old=next(p for p in a['expected'] if p['id']==keep)
                if old['check_in_date']!=start or old['check_out_date']!=end:
                    scalar(db,'SELECT dorm_booking.sync_1c_period(:org,:actor,:id,CAST(:start AS date),CAST(:end AS date))',org=org,actor=actor,id=keep,start=start,end=end)
                    counts['changed_periods']+=1
                if old['booking_status']=='PENDING_ADMIN':
                    scalar(db,'SELECT dorm_booking.confirm_booking_admin(:id,:actor)',id=old['booking_id'],actor=actor)
                    counts['confirmed_bookings']+=1
            else:
                scalar(db,"""INSERT INTO dorm_booking.bed_periods(organization_id,bed_id,check_in_date,check_out_date,period_type,status,existing_user_id,created_by,note)
                    VALUES (:org,:bed,CAST(:start AS date),CAST(:end AS date),'EXISTING_OCCUPANCY','ACTIVE',:uid,:actor,:note) RETURNING id""",org=org,bed=bid,start=start,end=end,uid=uid,actor=actor,note=f"1С, сверка {batch}; {target['contract']}")
                counts['created_periods']+=1
        counts['occupancy_updates']+=1
    for a in selected:
        if a['type']=='ONE_C_PRICE':
            t=row(db,"SELECT amount,status,billing_unit FROM dorm_booking.tariffs WHERE id=:id AND organization_id=:org FOR UPDATE",id=a['tariff_id'],org=org)
            if not t or t['status']!='ACTIVE' or t['billing_unit']!='MONTH' or Decimal(t['amount'])!=Decimal(a['expected']): fail('Тариф изменился после сверки',409)
            execute('UPDATE dorm_booking.tariffs SET amount=:amount WHERE id=:id AND organization_id=:org',amount=Decimal(a['target']),id=a['tariff_id'],org=org)
            counts['tariff_updates']+=1
        elif a['type']=='ONE_C_LINK':
            b=row(db,"""SELECT b.tariff_id,r.building_id,r.comfort_category_id,r.capacity,
                ARRAY(SELECT l.tariff_id FROM dorm_booking.bed_tariff_links l WHERE l.bed_id=b.id AND l.organization_id=b.organization_id ORDER BY l.tariff_id) AS links
                FROM dorm_booking.beds b JOIN dorm_booking.rooms r ON r.id=b.room_id AND r.organization_id=b.organization_id
                WHERE b.id=:id AND b.organization_id=:org FOR UPDATE OF b""",id=a['bed_id'],org=org)
            if not b or b['tariff_id']!=a['expected_primary'] or b['links']!=a['expected_links']: fail('Назначение тарифов изменилось после сверки',409)
            validate_tariffs(db,org,b['building_id'],b['comfort_category_id'],b['capacity'],[a['tariff_id']])
            execute('INSERT INTO dorm_booking.bed_tariff_links(organization_id,bed_id,tariff_id) VALUES (:org,:bed,:tariff) ON CONFLICT (bed_id,tariff_id) DO NOTHING',org=org,bed=a['bed_id'],tariff=a['tariff_id'])
            counts['tariff_updates']+=1
    return counts

"""Check a student login and its card variants; optionally reset a PENDING login group.
Run from the backend directory with the configured environment. Python 3.9+.
"""
import argparse
import getpass
import os
from pathlib import Path
import sys
from dotenv import load_dotenv
from sqlalchemy import create_engine, text


def run():
    parser = argparse.ArgumentParser(description='Check student login and student-card profiles.')
    parser.add_argument('--org', type=int, required=True)
    parser.add_argument('--login', required=True)
    parser.add_argument('--reset', action='store_true', help='Set one new password for all PENDING card profiles')
    args = parser.parse_args()
    root = Path.cwd()
    if not (root / 'main.py').is_file() or not (root / '.env').is_file():
        parser.error('Run from the backend directory containing main.py and .env')
    sys.path.insert(0, str(root))
    load_dotenv(root / '.env')
    from main import verify_hash, make_hash
    engine = create_engine(os.environ['DATABASE_URL'], pool_pre_ping=True)
    try:
        with engine.connect() as conn:
            records = conn.execute(text('''SELECT u.id, u.organization_id, u.login, u.role,
                u.status, u.deleted_at, u.password_hash, u.student_ticket_number,
                u.education_basis, u.study_status, u.selected_student_card,
                o.status AS org_status, o.platform_blocked_at
                FROM dorm_booking.users u
                LEFT JOIN dorm_booking.organizations o ON o.id=u.organization_id
                WHERE lower(u.login)=lower(:login) AND u.organization_id=:org
                  AND u.role='STUDENT'
                ORDER BY u.selected_student_card DESC, u.student_ticket_number NULLS LAST, u.id'''),
                {'login': args.login.strip(), 'org': args.org}).mappings().all()
        if not records:
            print('Student login not found in this organization.')
            return 1
        if any(u['deleted_at'] for u in records):
            print('The login contains deleted student-card rows. No changes made.')
            return 1
        hashes = {u['password_hash'] for u in records}
        if len(hashes) != 1:
            print('ERROR: password hashes differ between card profiles. No changes made.')
            return 1
        first = records[0]
        print('Login:', first['login'], '| Organization ID:', first['organization_id'])
        print('Card profiles:', len(records), '| Organization status:', first['org_status'])
        for u in records:
            print(' - ID:', u['id'], '| Ticket:', u['student_ticket_number'] or '—',
                  '| Selected:', bool(u['selected_student_card']), '| Status:', u['status'],
                  '| Basis:', u['education_basis'], '| Study:', u['study_status'])
        print('Password hash present:', bool(first['password_hash']))
        print('Stored login equals password:', verify_hash(first['login'], first['password_hash']))
        if not args.reset:
            print('Read-only check. No changes made.')
            return 0
        if any(u['status'] != 'PENDING' for u in records) or first['org_status'] != 'ACTIVE' or first['platform_blocked_at']:
            print('Reset allowed only when every card profile is PENDING and the organization is active.')
            return 1
        new = getpass.getpass('New initial password (at least 12 characters): ')
        if len(new) < 12 or new.casefold() == first['login'].casefold():
            print('Use at least 12 characters and a password different from the login.')
            return 1
        if new != getpass.getpass('Repeat new password: '):
            print('Passwords do not match. No changes made.')
            return 1
        if input(f'Type RESET {len(records)} to confirm for all card profiles: ') != f'RESET {len(records)}':
            print('Cancelled.')
            return 1
        hashed = make_hash(new)
        with engine.begin() as conn:
            conn.execute(text("SET LOCAL dorm_booking.student_group_password_update = 'on'"))
            result = conn.execute(text('''UPDATE dorm_booking.users AS u
                SET password_hash=:new_hash, updated_at=now()
                WHERE u.organization_id=:org AND lower(u.login)=lower(:login)
                  AND u.role='STUDENT' AND u.status='PENDING' AND u.deleted_at IS NULL
                  AND u.password_hash IS NOT DISTINCT FROM CAST(:old_hash AS text)
                  AND EXISTS (SELECT 1 FROM dorm_booking.organizations o
                    WHERE o.id=u.organization_id AND o.status='ACTIVE' AND o.platform_blocked_at IS NULL)'''),
                {'new_hash': hashed, 'org': args.org, 'login': args.login.strip(), 'old_hash': first['password_hash']})
            if result.rowcount != len(records):
                raise RuntimeError('The student-card group changed during reset; transaction rolled back.')
        print(f'Password updated for {len(records)} student-card profiles. Status remains PENDING until login.')
        return 0
    finally:
        engine.dispose()


if __name__ == '__main__':
    raise SystemExit(run())

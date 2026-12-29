"""Executed inside iris_app. Review model imports against the pinned IRIS release."""
import json
import sys
from app import app, db
from app.models.authorization import User, UserGroup, UserClient, UserFollowedCase, UserCaseEffectiveAccess
from app.models.cases import Cases
from app.iris_engine.access_control.utils import ac_get_user_cases_access, ac_recompute_effective_ac
from sqlalchemy.dialects.postgresql import insert

def checked(job,demo):
    uid, scope = job["id"],job["scope"]
    u=User.query.filter_by(id=uid,user=job["alias"]).with_for_update(of=User).one()
    if u.is_service_account or bool(u.active)!=job["active"]:
        return False
    if {g.group_id for g in UserGroup.query.filter_by(user_id=uid)}!=set(scope["groups"]):
        return False
    links=UserClient.query.filter_by(user_id=uid).all()
    if not all(c.allow_alerts for c in links) or {c.client_id for c in links}!=set(scope["customers"]):
        return False
    # IRIS v3's membership endpoint gives new customer links full case rights.
    # Downgrade reviewers before activation and recompute via the IRIS access engine.
    if job["review"] and not u.active and any(c.access_level!=2 for c in links):
        for link in links:
            link.access_level=2
        db.session.flush()
        ac_recompute_effective_ac(uid)
        u=User.query.filter_by(id=uid,user=job["alias"]).with_for_update(of=User).one()
        if u.active:
            return False
    if any(c.access_level!=(2 if job["review"] else 4) for c in links):
        return False
    expected=set(scope["cases"])
    stored={x.case_id:x.access_level for x in UserCaseEffectiveAccess.query.filter_by(user_id=uid)}
    if stored!=ac_get_user_cases_access(uid) or not set(stored.values())<={1,2,4}:
        return False
    visible={k for k,v in stored.items() if v in (2,4)}
    allowed=expected | (demo if job["review"] else set())
    if not expected.issubset(visible) or not visible.issubset(allowed):
        return False
    required=2 if job["review"] else 4
    if any(stored.get(k)!=required for k in visible):
        return False
    owned={c.case_id for c in Cases.query.filter(Cases.client_id.in_(scope["customers"]))}
    if not expected.issubset(owned):
        return False
    if not u.active:
        for cid in sorted(expected):
            db.session.execute(insert(UserFollowedCase).values(user_id=uid,case_id=cid)
                               .on_conflict_do_nothing(index_elements=["user_id","case_id"]))
        followed={x.case_id for x in UserFollowedCase.query.filter_by(user_id=uid)}
        if followed!=expected:
            return False
    return True

payload=json.load(sys.stdin)
with app.app_context():
    for job in payload["jobs"]:
        if checked(job,set(payload["demo"])):
            db.session.commit()
            print("CV_READY="+str(job["id"]))
        else:
            db.session.rollback()

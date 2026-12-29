"""Executed inside the Authentik server by sync.py via ak shell. Contains no credentials."""
from authentik.core.models import Group, User
from django.db import transaction
import json
import sys

def run(options):
    names = ("G1","G2","G3","Reviewers")
    mode = options["mode"]
    if mode=="bootstrap":
        for name in names:
            Group.objects.get_or_create(name=name, defaults={"is_superuser":False})
    groups = {name:Group.objects.get(name=name) for name in names}
    if any(g.is_superuser for g in groups.values()):
        raise RuntimeError("privileged group")
    if mode in ("assign","remove"):
        with transaction.atomic():
            u=User.objects.select_for_update().get(username=options["login"],type__in=["internal","external"])
            if u.is_superuser or not u.is_active:
                raise RuntimeError("identity ineligible")
            selected=groups[options["team"]]
            current=set(u.groups.filter(pk__in=[g.pk for g in groups.values()]).values_list("pk",flat=True))
            if mode=="remove":
                u.groups.remove(selected)
            elif current-{selected.pk} or options["team"]=="Reviewers":
                raise RuntimeError("manual review required")
            else:
                u.groups.add(selected)
        return []
    if mode!="publish":
        return []
    people=[]
    for u in User.objects.filter(is_active=True,type__in=["internal","external"]).prefetch_related("groups"):
        scopes=[g.name for g in u.groups.all() if g.name in groups]
        if not scopes or u.is_superuser:
            continue
        people.append({"uid":str(u.uid),"login":u.username,"alias":"cv-"+str(u.uuid).replace("-","")[:20],
                       "groups":scopes,"active":True,"admin":False})
    return people

print("COVAIN_RESULT="+json.dumps(run(json.load(sys.stdin)),ensure_ascii=True))

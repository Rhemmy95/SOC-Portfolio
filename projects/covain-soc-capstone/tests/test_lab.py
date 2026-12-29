from pathlib import Path
from unittest import TestCase, mock
import contextlib
import importlib.util
import io
import json
import os
import re
import sqlite3
import sys
import tempfile
import xml.etree.ElementTree as ET
import yaml

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from access.policy import validate
from detection.events import decode
from integration.bridge import deliver, reports, wazuh
from infra.cost import estimate

def read(path):
    return json.loads((ROOT/path).read_text(encoding='utf8'))

class Infrastructure(TestCase):
    def test_terraform_inventory(self):
        variables=(ROOT/'infra/variables.tf').read_text()
        inventory=re.findall(r'(iris|openvas|wazuh)\s*=\s*\{\s*instance\s*=\s*"(t3\.\w+)",\s*disk\s*=\s*(\d+),\s*desk\s*=\s*"(G[123])"',variables)
        self.assertEqual(set(inventory),{('iris','t3.medium','50','G1'),
                                         ('openvas','t3.large','100','G2'),
                                         ('wazuh','t3.large','100','G3')})
        network=(ROOT/'infra/network.tf').read_text()
        self.assertNotIn('resource "aws_nat_gateway"',network)
        self.assertTrue((ROOT/'infra/tests/lab.tftest.hcl').exists())

    def test_budget(self):
        self.assertEqual(str(round(estimate()['Total'],2)), '145.53')
        self.assertLess(estimate(hours=24)['Headroom'],0)
        self.assertLess(estimate(extras='5')['Headroom'],0)

    def test_assets(self):
        ids=[]
        for f in (ROOT/'detection').glob('*.xml'):
            ids.extend(r.attrib['id'] for r in ET.parse(f).iter('rule'))
        self.assertEqual(len(ids),len(set(ids)))
        self.assertTrue(set(ET.parse(ROOT/'detection/manager.xml').findtext('integration/rule_id').split(','))<=set(ids))
        counts=[]
        for f in sorted((ROOT/'automation').glob('G*.yml')):
            play=yaml.safe_load(f.read_text())[0]
            counts.append(len(play['vars']['targets']))
            self.assertEqual(play['connection'],'local')
            self.assertEqual(play['hosts'],'localhost')
        self.assertEqual(counts,[2,3,2])
        self.assertEqual(yaml.safe_load((ROOT/'automation/semaphore.yml').read_text())['services']['semaphore']['ports'],['127.0.0.1:3000:3000'])

class Identity(TestCase):
    def test_group_scope(self):
        policy=read('access/policy.example.json')
        for g in ('G1','G2','G3'):
            p=policy[g]
            row=dict(groups=[g],roles=p['roles'],staff=False,demo_access=False,
                     customers=[p['customer']],alert_customers=[p['customer']],following=p['cases'],
                     effective_cases=p['cases'],foreign_dashboard_rows=0,foreign_record_access=False)
            self.assertEqual(validate(row,policy),g)
            for patch in (dict(groups=[]),dict(groups=['G1','G2']),dict(staff=True),
                          dict(alert_customers=[2]),dict(demo_access=True),dict(foreign_dashboard_rows=1),
                          dict(foreign_record_access=True),dict(following=[1]),dict(effective_cases=[1])):
                with self.assertRaises(ValueError):
                    validate({**row,**patch},policy)

class Web(TestCase):
    def test_flask_desk(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            p=Path(tmp)
            (p/'key').write_bytes(os.urandom(32))
            gate=os.urandom(32).hex()
            (p/'gate').write_text(gate)
            with mock.patch.dict(os.environ,{'GROUP':'G1','DATA':tmp,'GATE_FILE':str(p/'gate')}):
                spec=importlib.util.spec_from_file_location('desk',ROOT/'desks/app.py')
                desk=importlib.util.module_from_spec(spec)
                spec.loader.exec_module(desk)
            c=desk.app.test_client()
            def req(path='/',user='learner',data=None):
                return c.open(path,base_url='https://localhost',headers={'X-Retail-Identity':user,
                    'X-Retail-Gate':gate} if user else {},method='POST' if data is not None else 'GET',data=data)
            self.assertEqual(req('/health',None).json['status'],'ok')
            self.assertEqual(req(user=None).status_code,403)
            body=req().get_data(as_text=True)
            self.assertIn('Managed Detection',body)
            self.assertEqual(req('/action',data={}).status_code,403)
            token=re.search(r'name=csrf value="([^"]+)"',body)[1]
            self.assertEqual(req('/action',data={'csrf':token,'client':'0','service':'0'}).status_code,303)
            self.assertIn('Ticket G1-1 saved',req().get_data(as_text=True))
            other=req(user='second').get_data(as_text=True)
            other_token=re.search(r'name=csrf value="([^"]+)"',other)[1]
            self.assertEqual(req('/action','second',{'csrf':other_token,'ticket':'1','phase':'0'}).status_code,409)

class Bridge(TestCase):
    def setUp(self):
        self.cfg=read('integration/bridge.example.json')
        self.task='00000000-0000-4000-8000-aaaaaaaaaaa1'
        self.cfg['tasks'][self.task]='G2'
        self.xml=f"""<report id="00000000-0000-4000-8000-aaaaaaaaaaa2">
         <task id="{self.task}"/><report><scan_run_status>Done</scan_run_status><scan_end>fixture</scan_end>
         <result_count><filtered>1</filtered></result_count>
         <results><result id="00000000-0000-4000-8000-aaaaaaaaaaa3">
         <name>Offline test only</name><severity>4.1</severity></result></results></report></report>""".encode()

    def test_desk_routing(self):
        for group,agent in [('G1','001'),('G2','002'),('G3','000')]:
            line=json.dumps(dict(brand='Covain',group=group,event='login_success',actor='fixture'))
            if group=='G3':
                line=json.dumps(line)[1:-1]
            row=decode('stamp '+line,group)
            alert=dict(data=row,agent={'id':agent},rule={'id':'110503'},id='fixture',timestamp='sample')
            self.assertEqual(wazuh(alert,self.cfg)['alert_customer_id'],self.cfg['customers'][group])
            with self.assertRaises(ValueError):
                wazuh({**alert,'agent':{'id':'002' if group!='G2' else '001'}},self.cfg)

    def test_identity_only_staff(self):
        row=dict(data=dict(ak_uuid=self.task,ak_action='login_failed'),agent={'id':'000'},
                 rule={'id':'110517'},timestamp='sample',id='fixture')
        event=wazuh(row,self.cfg)
        self.assertEqual(event['alert_customer_id'],self.cfg['customers']['staff'])
        self.assertEqual(event['alert_severity_id'],self.cfg['severities']['high'])
        self.assertNotIn('lab_group',event['alert_source_content'])

    def test_report_validation(self):
        result=reports(self.xml,self.cfg)[0]
        self.assertIn('Requires Validation',result['alert_title'])
        self.assertEqual(result['alert_customer_id'],self.cfg['customers']['G2'])
        self.assertEqual(reports(self.xml.replace(b'4.1',b'0.0'),self.cfg),[])
        for data in (self.xml.replace(b'Done',b'Running'), self.xml.replace(b'4.1',b'NaN'),
                     self.xml.replace(b'filtered>1',b'filtered>2'),b'<!DOCTYPE report>'+self.xml):
            with self.assertRaises(ValueError):
                reports(data,self.cfg)
        with self.assertRaises(KeyError):
            reports(self.xml,{**self.cfg,'tasks':{}})

    def test_replay_and_recovery(self):
        rows=reports(self.xml,self.cfg)
        key=rows[0]['alert_source_ref']
        api=mock.Mock()
        api.index.return_value={}
        with contextlib.closing(sqlite3.connect(':memory:')) as db:
            api.call.side_effect=TimeoutError
            with self.assertRaises(TimeoutError):
                deliver(rows,api,db)
            api.call.side_effect=None
            self.assertEqual(deliver(rows*2,api,db),1)
            self.assertEqual(deliver(rows,api,db),0)
            self.assertEqual(api.call.call_count,2)
        with contextlib.closing(sqlite3.connect(':memory:')) as db:
            api.index.return_value={key:4}
            self.assertEqual(deliver(rows,api,db),0)
            self.assertEqual(api.call.call_count,2)

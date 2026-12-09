"""Offline operator-only delivery contract. No production store or HTTP access."""
import unittest
from unittest.mock import patch
from dokimasia import matrix_send as m
from tests.instance_fixture import FIXTURE_PATH
ENV={'DOKIMASIA_MATRIX_USER':'@TEST:invalid','DOKIMASIA_MATRIX_ACCESS_TOKEN':'TEST',
     'DOKIMASIA_MATRIX_ROOM_ROBIN':'!operator:invalid','DOKIMASIA_MATRIX_ROOM_PARTNER':'!owner:invalid',
     'DOKIMASIA_INSTANCE_CONFIG':str(FIXTURE_PATH)}
REAL='🟡 **REVIEW** — model zei safe (90%) · notification\n📧 Testuitslag en deployment status\n👤 arts@example.org'
class OperatorDelivery(unittest.TestCase):
 def test_each_explicit_marker_rejects_owner_before_http(self):
  for marker in ({'test':True},{'synthetic':True},*({'message_kind':v} for v in m.OPERATOR_KINDS),*({'metadata':{k:v}} for k,v in [('test',True),('synthetic',True),('kind','health'),('purpose','acceptance')])):
   with self.subTest(marker=marker),patch.object(m,'_request') as req:
    with self.assertRaisesRegex(m.MatrixRoutingError,'operator-only'):m.send_to('partner',REAL,environ=ENV,secrets_env='/nonexistent',**marker)
    with self.assertRaisesRegex(m.MatrixRoutingError,'operator-only'):m.send('!owner:invalid',REAL,environ=ENV,secrets_env='/nonexistent',**marker)
    req.assert_not_called()
 def test_three_historical_test_shapes_are_operator_only(self):
  for text in ('[dokimasia test] Fase M','TEST Dokimasia uitrol — synthetische routeringscontrole.','🟠 **SUSPICIOUS** — model zei review (65%) · other\n📧 TEST Dokimasia routering — geen echte dreiging\n👤 Dokimasia TEST'):
   self.assertTrue(m.operator_only(text))
 def test_real_mail_body_is_not_scanned(self):
  self.assertFalse(m.operator_only(REAL+'\nTEST Dokimasia uitrol'))
  with patch.object(m,'_request',return_value=(200,{'event_id':'$offline'})) as req:
   m.send_to('partner',REAL,environ=ENV,secrets_env='/nonexistent')
   self.assertEqual(req.call_args.kwargs['body'],{'msgtype':'m.text','body':REAL})

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()

"""No-network PG-dialect contract: no production DSN and no database connection."""
import unittest
from unittest.mock import MagicMock
from dokimasia import cards

class CardIncidentPgTests(unittest.TestCase):
 def payload(self):
  return dict(action='investigate',mailbox='TEST@example.invalid',addr='sender@example.invalid',mid='<TEST-exact-mid@example.invalid>',nonce='TEST-nonce')
 def test_existing_incident_never_inserted_again(self):
  cur=MagicMock();cur.fetchone.return_value=(1,)
  self.assertEqual(cards._effect_pg(cur,self.payload(),mode='dark',box=None,source_folder='',junk_folder='Junk'),'queued')
  calls=cur.execute.call_args_list
  self.assertIn('pg_advisory_xact_lock',calls[0].args[0])
  self.assertIn("status IN ('queued','investigated')",calls[1].args[0])
  self.assertEqual(calls[1].args[1],('TEST@example.invalid','<TEST-exact-mid@example.invalid>'))
  self.assertFalse(any('INSERT INTO escalations' in c.args[0] for c in calls))
 def test_new_incident_keeps_exact_mid(self):
  cur=MagicMock();cur.fetchone.return_value=None
  self.assertEqual(cards._effect_pg(cur,self.payload(),mode='dark',box=None,source_folder='',junk_folder='Junk'),'queued')
  inserts=[c for c in cur.execute.call_args_list if 'INSERT INTO escalations' in c.args[0]]
  self.assertEqual(len(inserts),1)
  self.assertEqual(inserts[0].args[1][1:4],('TEST@example.invalid','<TEST-exact-mid@example.invalid>','sender@example.invalid'))

if __name__=='__main__':unittest.main()

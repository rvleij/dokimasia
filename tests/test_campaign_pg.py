"""Real isolated PG checks; DSN must name task-only socket and test database."""
import os,unittest,uuid,concurrent.futures,json
import psycopg2
from dokimasia.store import Store
from tests.test_campaign_metadata import CampaignTests,NOW,DAY,SHAPE
DSN=os.environ.get('DOKIMASIA_DSN','')
try:
    _target = psycopg2.extensions.parse_dsn(DSN)
except psycopg2.ProgrammingError:
    _target = {}
_host = _target.get('host', '')
_dbname = _target.get('dbname', '')
@unittest.skipUnless(
    _host.startswith('/') and ',' not in _host and not _target.get('hostaddr')
    and _dbname.startswith(('campaign_test', 'dsn_test')),
    'task-only disposable PG socket required',
)
class PgCampaign(unittest.TestCase):
    seed_prior=CampaignTests.seed_prior
    event=CampaignTests.event
    cfg=CampaignTests.cfg
    process=CampaignTests.process
    method=CampaignTests.method
    anomaly=CampaignTests.anomaly
    campaign=CampaignTests.campaign
    def setUp(self):
        self.schema='campaign_'+uuid.uuid4().hex
        self.admin=psycopg2.connect(DSN);self.admin.autocommit=True
        with self.admin.cursor() as c:c.execute('CREATE SCHEMA '+self.schema)
        self.dsn=DSN+" options='-c search_path="+self.schema+",public'"
        self.s=Store(self.dsn);self.s.mailbox='child@example.invalid';self.s.set_uidvalidity(self.s.mailbox,1);self.uid=0
    def tearDown(self):
        self.s.close()
        with self.admin.cursor() as c:c.execute('DROP SCHEMA '+self.schema+' CASCADE')
        self.admin.close()
    test_shared_reference_scoped_traces_no_reputation=CampaignTests.test_shared_reference_scoped_traces_no_reputation
    test_hour_burst_review_not_hard=CampaignTests.test_hour_burst_review_not_hard
    test_time_unusual_observation_only=CampaignTests.test_time_unusual_observation_only
    test_real_process_shared_ref_without_sibling_content=CampaignTests.test_real_process_shared_ref_without_sibling_content
    test_real_process_safe_known_cannot_erase_floor_and_queues_own_incident=CampaignTests.test_real_process_safe_known_cannot_erase_floor_and_queues_own_incident
    test_real_process_atomic_failure_rolls_back_mail_and_metadata=CampaignTests.test_real_process_atomic_failure_rolls_back_mail_and_metadata
    def test_concurrent_real_pg_writers_dedupe_restart(self):
        def run(i):
            s=Store.__new__(Store);s.dsn=self.dsn;s.db=psycopg2.connect(self.dsn);s.db.autocommit=True;s.mailbox='test-%d@example.invalid'%(i%3)
            try:return s.campaign_metadata('example.invalid',SHAPE,'<same>',now=NOW,write=True)['shared_dossier_ref']
            finally:s.close()
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:refs=list(pool.map(run,range(18)))
        self.assertEqual(len(set(refs)),1)
        self.assertEqual(len(self.s._rows('SELECT * FROM campaign_observations')),3)
        self.s.close();self.s=Store(self.dsn);self.s.mailbox='test-0@example.invalid'
        self.assertEqual(self.campaign('<same>',NOW+DAY+1)['shared_dossier_ref'],refs[0])
        self.assertEqual(len(self.s._rows('SELECT * FROM campaign_observations')),3)
if __name__=='__main__':unittest.main(verbosity=2)

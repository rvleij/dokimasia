"""Serve synthetic decisions over loopback for the Chromium acceptance probe.

Run only with DOKIMASIA_DECISIONS_TEST_SOCKET pointing to disposable PostgreSQL.
The fixture represents the trusted proxy; it never records cookies or form bodies.
"""
import json
from unittest.mock import patch

from dokimasia import cards
from dokimasia.card_server import CardHandler, CardHTTPServer, P0_ORIGIN
from tests.test_decision_http import _ProxyFixture
from tests.test_decisions_pg import ACL, MB, ROBIN, SECRET, DecisionFixture, db


class LoopbackHandler(CardHandler):
    def parse_request(self):
        if not super().parse_request():
            return False
        self.headers['X-Authentik-Uid'] = ROBIN.subject
        # Translate the one expected test origin; the live Origin check is unchanged.
        assert isinstance(self.server, CardHTTPServer)
        if self.headers.get_all('Origin') == [f'http://127.0.0.1:{self.server.server_port}']:
            self.headers.replace_header('Origin', P0_ORIGIN)
        return True

    def send_response(self, code, message=None):
        print(json.dumps([self.command, self.path, code]), flush=True)
        super().send_response(code, message)


def main():
    fixture = DecisionFixture()
    fixture.setUpClass()
    try:
        fixture.setUp()
        fixture.install_review()
        fixture.query('''INSERT INTO mail(mailbox,uidvalidity,uid,first_seen,status,subject,decision_evidence)
                         VALUES(%s,17,9,extract(epoch FROM now())::bigint-5,'classified','TEST zonder kaart',
                         '{"investigation":{"summary":"TEST uitkomst","rule":"test_voorbeeld","outcome":"verlaagd"}}')''', (MB,))
        case_ids = []
        for uid in range(2, 6):
            addr = f'test-{uid}@example.test'
            mid = f'<TEST-{uid}@example.test>'
            fixture.query('''INSERT INTO mail(mailbox,uidvalidity,uid,from_addr,message_id,first_seen,status,subject,decision_evidence)
                             VALUES(%s,17,%s,%s,%s,1,'classified',%s,
                             '{"investigation":{"completed":true,"version":1,"summary":"TEST rapport","verdict":"onbeslist"}}')''',
                          (MB, uid, addr, mid, f'TEST — portalbevestiging {uid} ' + ('lang'*45 if uid in (2, 3) else '')))
            case_ids.append(fixture.mail(uid=uid, addr=addr, mid=mid))
        with (patch.object(cards, 'resolve_secret', return_value=SECRET),
              _ProxyFixture(('127.0.0.1', 0), ensure_schema=False, decision_access=ACL,
                            decision_writes=True, store_factory=lambda: db('dokimasia_cards')) as server):
            server.RequestHandlerClass = LoopbackHandler
            print(json.dumps(dict(port=server.server_port, ids=case_ids)), flush=True)
            server.serve_forever()
    finally:
        fixture.tearDownClass()


if __name__ == '__main__':
    main()

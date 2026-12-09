"""Network cutover guardrails: no Docker invocation or production state access."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('deploy_network', Path(__file__).resolve().parents[1] / 'scripts/dokimasia-deploy.py')
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)


class NetworkCutoverTests(unittest.TestCase):
    def test_accept_only_exact_network_delta_in_either_direction(self):
        compose_path = Path(__file__).resolve().parents[1] / 'deploy/compose.yaml'
        if compose_path.is_file():
            v6 = compose_path.read_bytes()
        else:
            v6 = (
                b"services:\n"
                b"  postgres:\n"
                b"    image: postgres:16\n"
                b"\n"
                + d.IPV6_BLOCK
                + b"volumes:\n"
                b"  pgdata:\n"
            )
        self.assertEqual(v6.count(d.IPV6_BLOCK), 1)
        v4 = v6.replace(d.IPV6_BLOCK, b'')
        self.assertIs(d.network_delta(v4, v6), True)
        self.assertIs(d.network_delta(v6, v4), False)
        for modified in (v4, v6.replace(b'172.24.', b'172.42.'), v6 + b'\n# unrelated edit'):
            with self.assertRaises(ValueError):
                d.network_delta(v4, modified)

    def test_all_docker_pools_checked_for_overlap(self):
        def net(name, pool, ipv6):
            return {'Name': name, 'EnableIPv6': ipv6, 'IPAM': {'Config': [{'Subnet': pool}]}}
        predecessor = net('dokimasia_default', '172.24.0.0/16', False)
        for pool, collides in [('fd00:c121:2::/80', True), ('fd00:c121::/32', True),
                               ('fd00:c121:1::/64', False), ('172.22.0.0/16', False)]:
            networks = [predecessor, net('another', pool, ':' in pool)]
            with patch.object(d.d, 'command', side_effect=['old\nother\n', json.dumps(networks)]):
                if collides:
                    with self.assertRaisesRegex(ValueError, 'overlaps Docker network another'):
                        d.bridge_preflight(True)
                else:
                    d.bridge_preflight(True)

    def test_down_without_volumes_and_no_up_if_old_network_remains(self):
        with patch.object(d.d, 'command', side_effect=['', 'bridge\ndokimasia_default\n']) as cmd:
            with self.assertRaisesRegex(ValueError, 'still exists'):
                d.network_down()
        self.assertEqual(cmd.call_args_list[0].args, (*d.d.compose(), 'down'))

    def test_dns_aliases_and_ipv6_default_route_checked_on_two_units(self):
        routes = '0'*32 + ' 00 ' + '0'*32 + ' 00 ' + '0'*32 + ' 00000400 00000000 00000000 00000003 eth0\n'
        net = json.dumps([{'EnableIPv6': True, 'IPAM': {'Config': [
            {'Subnet': '172.24.0.0/16'}, {'Subnet': 'fd00:c121:2::/64'}]}}])
        with patch.object(d.d, 'command', side_effect=[net, 'TEST-resolved', routes, 'TEST-resolved', routes]) as cmd:
            d.bridge_postconditions(True)
        self.assertEqual([c.args[2] for c in cmd.call_args_list if c.args[-1] == 'dokimasia-postgres'],
                         ['dokimasia-robin', 'dokimasia-partner'])
        with patch.object(d.d, 'command', side_effect=[net, 'TEST-resolved', routes.replace('eth0', 'lo')]):
            with self.assertRaisesRegex(ValueError, 'no non-loopback'):
                d.bridge_postconditions(True)

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()

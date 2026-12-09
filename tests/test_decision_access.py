"""Synthetic subjects only: these tests are not Authentik account proof."""
import unittest
from typing import Any

from dokimasia.decision_access import DecisionAccess, Permission, Principal


ISSUER = 'https://id.example.invalid/application/o/dokimasia/'
PROVIDER = 'test-provider-id'
ROBIN = 'test-subject-a'
PARTNER = 'test-subject-b'
UNASSIGNED = 'test-subject-c'
MAILBOXES = {'robin', 'child1', 'child2', 'partner'}
READ = Permission.READ_DECISIONS
ANSWER = Permission.ANSWER_DECISIONS


class DecisionAccessTest(unittest.TestCase):
    def setUp(self):
        self.acl = DecisionAccess(
            issuer=ISSUER,
            provider=PROVIDER,
            principals={
                ROBIN: frozenset({'robin', 'child1', 'child2'}),
                PARTNER: frozenset({'partner'}),
            },
        )

    def test_three_subject_matrix_for_queries_and_per_row_answers(self):
        for subject, expected in ((ROBIN, {'robin', 'child1', 'child2'}),
                                  (PARTNER, {'partner'}), (UNASSIGNED, set())):
            principal = Principal(ISSUER, PROVIDER, subject)
            for permission in (READ, ANSWER):
                with self.subTest(subject=subject, permission=permission):
                    self.assertEqual(self.acl.mailboxes(principal, permission), expected)
                    for mailbox in MAILBOXES:
                        self.assertIs(self.acl.allows(principal, permission, mailbox),
                                      mailbox in expected)

    def test_missing_unknown_wrong_context_and_no_default_grant(self):
        empty = DecisionAccess(issuer=ISSUER, provider=PROVIDER)
        unbound = DecisionAccess(
            issuer=ISSUER,
            provider=PROVIDER,
            principals={ROBIN: frozenset({'robin', 'child1', 'child2'})},
        )
        principals: tuple[Any, ...] = (None, {'X-authentik-uid': ROBIN}, ROBIN,
                      Principal(ISSUER, PROVIDER, UNASSIGNED),
                      Principal(ISSUER, 'other-provider', ROBIN),
                      Principal('https://wrong.example.invalid/', PROVIDER, ROBIN))
        for operation in (READ, ANSWER):
            for principal in principals:
                self.assertFalse(self.acl.mailboxes(principal, operation))
            self.assertFalse(empty.mailboxes(Principal(ISSUER, PROVIDER, ROBIN), operation))
            self.assertFalse(unbound.mailboxes(Principal(ISSUER, PROVIDER, PARTNER), operation))

    def test_no_implicit_list_management_or_admin_and_no_name_resolution(self):
        for subject in (ROBIN, PARTNER, 'robin', 'partner', 'child1', 'child2',
                        'admin', 'robin@example.invalid'):
            principal = Principal(ISSUER, PROVIDER, subject)
            permissions: tuple[Any, ...] = (Permission.MANAGE_LISTS, 'read_decisions', None)
            for permission in permissions:
                self.assertFalse(self.acl.mailboxes(principal, permission))
            if subject not in (ROBIN, PARTNER):
                self.assertFalse(self.acl.mailboxes(principal, READ))
                self.assertFalse(self.acl.mailboxes(principal, ANSWER))
        bad_mailboxes: tuple[Any, ...] = ('admin', '*', 'Robin', 'robin ', 'unconfigured', None)
        for mailbox in bad_mailboxes:
            self.assertFalse(self.acl.allows(Principal(ISSUER, PROVIDER, ROBIN), ANSWER, mailbox))

    def test_bad_or_conflicting_bindings_are_configuration_errors(self):
        bad_subjects: tuple[Any, ...] = ('', ' ', 'abc, xyz', 'abc\nxyz', True, 'a' * 513)
        for subject in bad_subjects:
            with self.subTest(subject=subject), self.assertRaises(ValueError):
                Principal(ISSUER, PROVIDER, subject)
            with self.assertRaises(ValueError):
                DecisionAccess(issuer=ISSUER, provider=PROVIDER, principals={subject: frozenset({'robin'})})
        with self.assertRaises(ValueError):
            DecisionAccess(issuer=ISSUER, provider='', principals={ROBIN: frozenset({'robin'})})
        with self.assertRaises(ValueError):
            DecisionAccess(issuer=ISSUER, provider=PROVIDER, principals={ROBIN: 'robin'})

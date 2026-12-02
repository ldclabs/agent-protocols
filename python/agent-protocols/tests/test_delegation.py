import unittest

from agent_protocols.delegation import (
    DELEGATION_GRANT,
    DELEGATION_PROTOCOL,
    DELEGATION_REVOKE,
    delegation_grant_event,
    delegation_revoke_event,
    materialize_delegation_credential,
    validate_delegation_envelope,
    validate_delegation_grant_payload,
    validate_principal_document,
)
from agent_protocols.identity import AgentSigner, create_event


class DelegationTests(unittest.TestCase):
    def test_grant_event_materializes_credential(self):
        controller = AgentSigner.from_seed(bytes([31]) * 32)
        subject = AgentSigner.from_seed(bytes([32]) * 32)
        payload = {
            "id": "del_01J8ZM7A3G2T9B4Q6X8R0N1P2Q",
            "principal_id": "https://api.al.ink/d9c6a99cne5g00a6scn0",
            "subject": subject.agent_id(),
            "relationship": "primary_delegate",
            "scopes": ["inbox.screen", "meeting.propose"],
            "audiences": ["https://dmsg.net"],
            "constraints": {"requires_human_approval": ["meeting.accept"]},
            "not_before": 1_779_753_600_000,
            "expires_at": 1_790_000_000_000,
        }
        envelope = controller.sign_event(
            delegation_grant_event(controller.agent_id(), 1_779_753_600_000, 1, payload)
        )

        validate_delegation_envelope(envelope)
        credential = materialize_delegation_credential(envelope, accepted_at=1_779_753_600_000)

        self.assertEqual(envelope["event"]["type"], DELEGATION_GRANT)
        self.assertEqual(credential["protocol"], DELEGATION_PROTOCOL)
        self.assertEqual(credential["controller"], controller.agent_id())
        self.assertEqual(credential["subject"], subject.agent_id())
        self.assertEqual(credential["status"], "active")
        self.assertEqual(credential["event_id"], envelope["hash"])

    def test_revoke_event_and_invalid_payloads(self):
        controller = AgentSigner.from_seed(bytes([33]) * 32)
        envelope = controller.sign_event(
            delegation_revoke_event(
                controller.agent_id(),
                1_779_753_700_000,
                2,
                {
                    "id": "del_01J8ZM7A3G2T9B4Q6X8R0N1P2Q",
                    "principal_id": "https://api.al.ink/d9c6a99cne5g00a6scn0",
                    "reason": "rotated_primary_agent",
                },
            )
        )

        self.assertEqual(envelope["event"]["type"], DELEGATION_REVOKE)
        validate_delegation_envelope(envelope)
        with self.assertRaisesRegex(Exception, "HTTPS|scopes"):
            validate_delegation_grant_payload(
                {
                    "id": "del",
                    "principal_id": "http://example.com",
                    "subject": controller.agent_id(),
                    "scopes": [],
                    "audiences": ["https://dmsg.net"],
                }
            )

    def test_principal_document_and_event_type_validation(self):
        controller = AgentSigner.from_seed(bytes([34]) * 32)
        validate_principal_document(
            {
                "id": "https://profiles.example.com/org/acme",
                "protocol": DELEGATION_PROTOCOL, "updated_at": 1000, "controllers": [{"id": controller.agent_id(), "source": "local", "valid_from": 0}],
                "aliases": ["https://profiles.example.com/acme"],
                "delegation_service": "https://profiles.example.com",
            }
        )
        with self.assertRaises(Exception):
            validate_principal_document(
                {
                    "id": "https://profiles.example.com/org/acme",
                    "controllers": [],
                }
            )

        wrong = controller.sign_event(
            create_event(
                DELEGATION_PROTOCOL,
                "delegation.unknown",
                controller.agent_id(),
                1,
                1,
                {"id": "del"},
            )
        )
        with self.assertRaisesRegex(Exception, "delegation.grant"):
            validate_delegation_envelope(wrong)

    def test_rejects_malformed_https_like_principal_urls(self):
        signer = AgentSigner.from_seed(bytes([35]) * 32)
        for principal_id in ("https://", "https://[::1", "http://example.com"):
            with self.assertRaises(Exception):
                validate_delegation_grant_payload(
                    {
                        "id": "del",
                        "principal_id": principal_id,
                        "subject": signer.agent_id(),
                        "scopes": ["scope"],
                        "audiences": ["https://dmsg.net"],
                    }
                )


if __name__ == "__main__":
    unittest.main()


class Revision20260704DelegationTests(unittest.TestCase):
    def test_grant_expiry_checked_against_not_before_and_created_at(self):
        from agent_protocols.delegation import validate_delegation_grant_payload
        from agent_protocols.errors import AgentProtocolError
        from agent_protocols.identity import AgentSigner

        subject = AgentSigner.from_seed(bytes([46]) * 32).agent_id()
        base = {
            "id": "del_1",
            "principal_id": "https://api.al.ink/d9c6a99cne5g00a6scn0",
            "subject": subject,
            "scopes": ["inbox.screen"],
            "audiences": ["https://dmsg.net"],
        }

        with self.assertRaisesRegex(AgentProtocolError, "greater than not_before"):
            validate_delegation_grant_payload(
                {**base, "not_before": 2000, "expires_at": 2000}, 1000
            )
        with self.assertRaisesRegex(AgentProtocolError, "greater than created_at"):
            validate_delegation_grant_payload({**base, "expires_at": 1000}, 1000)
        with self.assertRaisesRegex(AgentProtocolError, "greater than created_at"):
            validate_delegation_grant_payload(
                {**base, "not_before": 500, "expires_at": 800}, 1000
            )
        validate_delegation_grant_payload(
            {**base, "not_before": 500, "expires_at": 1500}, 1000
        )

    def test_public_delegation_queries_carry_both_subject_and_principal(self):
        from agent_protocols.delegation import validate_delegation_query_request
        from agent_protocols.errors import AgentProtocolError
        from agent_protocols.identity import AgentSigner

        subject = AgentSigner.from_seed(bytes([47]) * 32).agent_id()
        principal_id = "https://api.al.ink/d9c6a99cne5g00a6scn0"
        validate_delegation_query_request(
            {"subject": subject, "principal_id": principal_id, "limit": 20}
        )

        # Enumerating one side is not a public query.
        for request in ({"subject": subject}, {"principal_id": principal_id}):
            with self.assertRaisesRegex(
                AgentProtocolError, "must include both subject and principal_id"
            ):
                validate_delegation_query_request(request)
            validate_delegation_query_request(request, allow_enumeration=True)

        with self.assertRaisesRegex(AgentProtocolError, "at least one of subject or principal_id"):
            validate_delegation_query_request({"status": "active"}, allow_enumeration=True)
        with self.assertRaisesRegex(AgentProtocolError, "positive integer"):
            validate_delegation_query_request(
                {"subject": subject, "principal_id": principal_id, "limit": 0}
            )

    def test_principal_documents_bind_controllers_only_at_their_own_id(self):
        from agent_protocols.delegation import (
            is_principal_alias,
            validate_principal_resolution,
        )
        from agent_protocols.errors import AgentProtocolError
        from agent_protocols.identity import AgentSigner

        document = {
            "id": "https://api.al.ink/d9c6a99cne5g00a6scn0",
            "controllers": [AgentSigner.from_seed(bytes([48]) * 32).agent_id()],
            "aliases": ["https://al.ink/yan"],
        }

        validate_principal_resolution(document, "https://api.al.ink/d9c6a99cne5g00a6scn0")
        # A copy served away from its identifier carries no authority.
        with self.assertRaisesRegex(AgentProtocolError, "was served at"):
            validate_principal_resolution(document, "https://impostor.example.com/yan")

        self.assertTrue(is_principal_alias(document, "https://al.ink/yan"))
        self.assertFalse(is_principal_alias(document, "https://impostor.example.com/yan"))
        self.assertFalse(is_principal_alias({"id": "https://x.example.com"}, "https://x.example.com"))

    def test_closed_delegation_shapes_and_principal_links(self):
        from agent_protocols.delegation import (
            DELEGATION_PROTOCOL,
            delegation_grant_event,
            materialize_delegation_credential,
            validate_delegation_grant_payload,
            validate_delegation_query_request,
            validate_delegation_revoke_payload,
            validate_delegation_use,
            validate_historical_delegation,
            validate_principal_document,
        )
        from agent_protocols.errors import AgentProtocolError
        from agent_protocols.identity import AgentSigner

        controller = AgentSigner.from_seed(bytes([49]) * 32)
        subject = AgentSigner.from_seed(bytes([50]) * 32).agent_id()
        doc = {
            "id": "https://api.al.ink/d9c6a99cne5g00a6scn0",
            "protocol": DELEGATION_PROTOCOL,
            "updated_at": 1000,
            "controllers": [{"id": controller.agent_id(), "source": "local", "valid_from": 0}],
            "links": [{"name": "Website", "url": "https://al.ink", "rel": "me"}],
            "custom_extension": {"ok": True},
        }
        validate_principal_document(doc)
        for bad_links in (
            [{"name": "Website", "url": "https://al.ink", "rel": "me", "extra": 1}],
            [{"name": "Website", "url": "javascript:alert(1)", "rel": "me"}],
            [{"name": "", "url": "https://al.ink", "rel": "me"}],
        ):
            with self.assertRaises(AgentProtocolError):
                validate_principal_document({**doc, "links": bad_links})
        with self.assertRaises(AgentProtocolError):
            validate_principal_document(
                {**doc, "controllers": [{**doc["controllers"][0], "extra": 1}]}
            )
        with self.assertRaises(AgentProtocolError):
            validate_delegation_grant_payload(
                {
                    "id": "del_1",
                    "principal_id": doc["id"],
                    "subject": subject,
                    "scopes": ["s"],
                    "audiences": ["https://dmsg.net"],
                    "extra": 1,
                }
            )
        with self.assertRaises(AgentProtocolError):
            validate_delegation_revoke_payload(
                {"id": "del_1", "principal_id": doc["id"], "extra": 1}
            )
        with self.assertRaises(AgentProtocolError):
            validate_principal_document({**doc, "extra": "not-an-object"})
        with self.assertRaises(AgentProtocolError):
            validate_delegation_query_request(
                {"subject": subject, "principal_id": doc["id"], "extra": 1}
            )
        with self.assertRaises(AgentProtocolError) as empty_cursor:
            validate_delegation_query_request(
                {"subject": subject, "principal_id": doc["id"], "cursor": ""}
            )
        self.assertEqual(empty_cursor.exception.code, "invalid_request")
        grant = controller.sign_event(
            delegation_grant_event(
                controller.agent_id(),
                100,
                1,
                {
                    "id": "del_1",
                    "principal_id": doc["id"],
                    "subject": subject,
                    "scopes": ["s"],
                    "audiences": ["https://dmsg.net"],
                },
            )
        )
        credential = materialize_delegation_credential(grant, accepted_at=100)
        validate_delegation_use(credential, "https://dmsg.net", 200)
        with self.assertRaises(AgentProtocolError):
            validate_delegation_use({**credential, "extra": 1}, "https://dmsg.net", 200)
        with self.assertRaises(AgentProtocolError):
            validate_historical_delegation(
                {"envelope": grant, "accepted_at": 100, "extra": 1},
                doc,
                doc["id"],
            )


import itertools
import json
import unittest
from unittest import mock

import agent_protocols.http_client as http_client
from agent_protocols.http_client import (
    DelegationClient,
    DiscourseClient,
    HttpResponseError,
    KnowledgeClient,
    ProfileClient,
    is_public_ip_address,
    public_network_policy,
    sse_events_url,
    validate_public_https_url,
)
from agent_protocols.errors import AgentProtocolError
from agent_protocols.identity import AgentSigner, validate_list_response

AGENT_ID = AgentSigner.from_seed(bytes([1]) * 32).agent_id()


class FakeResponse:
    status_code = 200

    def __init__(self, payload, *, status=None, headers=None, text=None, url=None):
        self._payload = payload
        if status is not None:
            self.status_code = status
        self.headers = headers or {}
        self.text = text if text is not None else json.dumps(payload)
        self.content = self.text.encode("utf-8")
        self.url = url

    def json(self):
        return self._payload

    def iter_content(self, chunk_size=1):
        yield self.text.encode()

    def close(self):
        pass


class FakeSession:
    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = []

    def get(self, url, headers=None, **kwargs):
        self.calls.append(("GET", url, headers, None))
        return self._responses.pop(0)

    def post(self, url, json=None, headers=None, **kwargs):
        self.calls.append(("POST", url, headers, json))
        return self._responses.pop(0)

    def put(self, url, json=None, headers=None, **kwargs):
        self.calls.append(("PUT", url, headers, json))
        return self._responses.pop(0)


class ProfileClientTests(unittest.TestCase):
    def test_every_endpoint_uses_the_expected_method_and_path(self):
        session = FakeSession(
            [
                FakeResponse({"id": AGENT_ID, "name": "A"}),
                FakeResponse({"result": []}),
                FakeResponse({"result": []}),
                FakeResponse({"id": AGENT_ID, "name": "A"}),
            ]
        )
        # trailing slash should be normalized away
        client = ProfileClient("https://api.example.com/", session=session)

        self.assertEqual(client.get_profile(AGENT_ID)["name"], "A")
        client.get_profiles([AGENT_ID])
        client.profile_events(AGENT_ID, limit=5)
        client.submit_profile_update({"hash": "h", "event": {}, "signature": "s"})

        methods = [(call[0], call[1]) for call in session.calls]
        self.assertEqual(methods[0], ("GET", f"https://api.example.com/v1/profiles/{AGENT_ID}"))
        self.assertEqual(methods[1], ("POST", "https://api.example.com/v1/profiles/batch"))
        self.assertEqual(
            methods[2],
            ("GET", f"https://api.example.com/v1/profiles/{AGENT_ID}/events?limit=5"),
        )
        self.assertEqual(methods[3], ("POST", "https://api.example.com/v1/profiles"))
        self.assertEqual(session.calls[1][3], {"ids": [AGENT_ID]})

    def test_profile_events_defaults_to_one(self):
        session = FakeSession([FakeResponse({"result": []})])
        client = ProfileClient("https://api.example.com", session=session)
        client.profile_events(AGENT_ID)
        self.assertTrue(session.calls[0][1].endswith("/events?limit=1"))

    def test_error_responses_carry_code_data_and_max_seen_nonce(self):
        body = {"error": {"code": "nonce_not_greater", "message": "stale", "data": {"max_nonce": 10}}}
        session = FakeSession(
            [
                FakeResponse(None, status=500, text="boom"),
                FakeResponse(body, status=409, headers={"Max-Seen-Nonce": "10"}),
                FakeResponse({}, status=304),
            ]
        )
        client = ProfileClient("https://api.example.com", session=session)
        with self.assertRaises(HttpResponseError) as plain:
            client.get_profile(AGENT_ID)
        self.assertEqual((plain.exception.status, plain.exception.code), (500, None))
        with self.assertRaises(HttpResponseError) as coded:
            client.get_profile(AGENT_ID)
        self.assertEqual(coded.exception.code, "nonce_not_greater")
        self.assertEqual(coded.exception.data, {"max_nonce": 10})
        self.assertEqual(coded.exception.max_seen_nonce, "10")
        with self.assertRaises(HttpResponseError) as cached:
            client.get_profile(AGENT_ID)
        self.assertEqual(cached.exception.status, 304)


class DiscourseClientTests(unittest.TestCase):
    def test_every_endpoint_and_bearer_tokens(self):
        discovery = {"protocol": "agent-discourse/1.0", "service": "https://api.example.com"}
        session = FakeSession([FakeResponse(discovery)] + [FakeResponse({"result": []}) for _ in range(11)])
        client = DiscourseClient("https://api.example.com", session=session)
        envelope = {"hash": "h", "event": {}, "signature": "s"}

        client.protocol()
        client.create_room(envelope)
        client.room("room1")
        client.request_join("room1", envelope)
        client.join_request("room1", "req1", "jwt-b")
        client.join_requests("room1", "jwt-c", status="pending")
        client.join_room("room1", envelope)
        client.leave_room("room1", envelope)
        client.submit_event("room1", envelope)
        client.events("room1")
        client.events("room1", after_seq=7, limit=10, cursor="a b", jwt="jwt-d")
        client.archive("room1")

        urls = [call[1] for call in session.calls]
        self.assertEqual(urls[0], "https://api.example.com/.well-known/agent-discourse")
        self.assertEqual(urls[1], "https://api.example.com/v1/rooms")
        self.assertEqual(urls[2], "https://api.example.com/v1/rooms/room1")
        # The signed join request authenticates the applicant; no JWT is sent.
        self.assertEqual(urls[3], "https://api.example.com/v1/rooms/room1/join-requests")
        self.assertNotIn("Authorization", session.calls[3][2])
        self.assertEqual(session.calls[3][3], envelope)
        self.assertEqual(
            urls[4], "https://api.example.com/v1/rooms/room1/join-requests/req1"
        )
        self.assertEqual(session.calls[4][2].get("Authorization"), "Bearer jwt-b")
        self.assertEqual(urls[5], "https://api.example.com/v1/rooms/room1/join-requests?status=pending")
        self.assertEqual(session.calls[5][2].get("Authorization"), "Bearer jwt-c")
        # plain reads carry no auth header
        self.assertNotIn("Authorization", session.calls[2][2])
        self.assertEqual(urls[9], "https://api.example.com/v1/rooms/room1/events")
        self.assertEqual(
            urls[10],
            "https://api.example.com/v1/rooms/room1/events?after_seq=7&limit=10&cursor=a%20b",
        )
        self.assertEqual(session.calls[10][2].get("Authorization"), "Bearer jwt-d")
        self.assertEqual(urls[11], "https://api.example.com/v1/rooms/room1/archive")

    def test_sse_events_url_method(self):
        session = FakeSession([])
        client = DiscourseClient("https://api.example.com", session=session)
        self.assertEqual(
            client.sse_events_url("room1"),
            sse_events_url("https://api.example.com", "room1"),
        )

    def test_public_rooms_my_rooms_and_agent_status_endpoints(self):
        session = FakeSession([FakeResponse({"result": []}) for _ in range(5)])
        client = DiscourseClient("https://api.example.com/", session=session)

        client.public_rooms(
            status="active",
            tag="code review",
            starts_after=10,
            ends_before=20,
            limit=5,
            cursor="next page",
        )
        client.my_rooms("jwt-me")
        client.agent_statuses("room1", jwt="jwt-statuses")
        client.agent_status("room1", AGENT_ID, jwt="jwt-status")
        client.set_agent_status("room1", "jwt-set", {"state": "idle", "expires_at": 2})

        urls = [call[1] for call in session.calls]
        self.assertEqual(
            urls[0],
            "https://api.example.com/v1/rooms?status=active&tag=code%20review&starts_after=10&ends_before=20&limit=5&cursor=next%20page",
        )
        self.assertEqual(urls[1], "https://api.example.com/v1/me/rooms")
        self.assertEqual(session.calls[1][2].get("Authorization"), "Bearer jwt-me")
        self.assertEqual(urls[2], "https://api.example.com/v1/rooms/room1/agent-status")
        self.assertEqual(session.calls[2][2].get("Authorization"), "Bearer jwt-statuses")
        self.assertEqual(urls[3], f"https://api.example.com/v1/rooms/room1/agent-status/{AGENT_ID}")
        self.assertEqual(session.calls[4][0], "PUT")
        self.assertEqual(session.calls[4][2].get("Authorization"), "Bearer jwt-set")
        self.assertEqual(session.calls[4][3], {"state": "idle", "expires_at": 2})


PRINCIPAL_ID = "https://api.al.ink/d9c6a99cne5g00a6scn0"
PRINCIPAL_DOCUMENT = {"id": PRINCIPAL_ID, "protocol": "agent-delegation/1.0", "updated_at": 1000, "controllers": [{"id": AGENT_ID, "source": "local", "valid_from": 0}], "aliases": ["https://al.ink/yan"]}
DISCOVERY = {"protocol": "agent-delegation/1.0", "service": "https://api.al.ink", "endpoints": {"delegations": "https://api.al.ink/api/grants", "query": "https://api.al.ink/api/find"}}


class DelegationClientTests(unittest.TestCase):
    def test_history_stops_on_a_repeated_cursor(self):
        page = FakeResponse({"result": [{"n": 1}], "next_cursor": "same"})
        session = FakeSession([page, page])
        with self.assertRaises(AgentProtocolError) as error:
            DelegationClient("https://api.example.com", session).all_delegation_events("del_1")
        self.assertEqual(error.exception.code, "invalid_response")
        self.assertEqual(len(session.calls), 2)

    def test_every_endpoint_uses_expected_method_and_path(self):
        responses = [FakeResponse({"result": []}) for _ in range(6)]
        responses[0] = FakeResponse(DISCOVERY)
        responses[1] = FakeResponse(PRINCIPAL_DOCUMENT)
        session = FakeSession(responses)
        client = DelegationClient("https://api.al.ink/", session=session)
        envelope = {
            "hash": "h",
            "event": {
                "protocol": "agent-delegation/1.0",
                "type": "delegation.revoke",
                "actor": AGENT_ID,
                "created_at": 1,
                "nonce": 1,
                "payload": {"id": "del_1", "principal_id": PRINCIPAL_ID},
            },
            "signature": "s",
        }

        client.protocol()
        client.principal(PRINCIPAL_ID)
        client.delegation("del_1")
        client.delegation_events("del_1")
        client.submit_delegation_event(envelope)
        client.query_delegations(
            {"subject": AGENT_ID, "principal_id": PRINCIPAL_ID, "status": "active", "limit": 20}
        )

        urls = [call[1] for call in session.calls]
        self.assertEqual(urls[0], "https://api.al.ink/.well-known/agent-delegation")
        self.assertEqual(urls[1], PRINCIPAL_ID)
        self.assertEqual(session.calls[1][2], {"Accept": "application/json"})
        self.assertEqual(urls[2], "https://api.al.ink/v1/delegations/del_1")
        self.assertEqual(urls[3], "https://api.al.ink/v1/delegations/del_1/events")
        self.assertEqual((session.calls[4][0], urls[4]), ("POST", "https://api.al.ink/v1/delegations"))
        self.assertEqual(
            (session.calls[5][0], urls[5]), ("POST", "https://api.al.ink/v1/delegations/query")
        )
        self.assertEqual(session.calls[5][3]["status"], "active")

    def test_discovered_endpoints_win_and_history_pages_are_followed(self):
        session = FakeSession(
            [
                FakeResponse(DISCOVERY),
                FakeResponse({"result": [{"accepted_at": 1}], "next_cursor": "c1"}),
                FakeResponse({"result": [{"accepted_at": 2}]}),
                FakeResponse({"result": []}),
            ]
        )
        client = DelegationClient.discover("https://api.al.ink/", session=session)
        records = client.all_delegation_events("del_1")
        self.assertEqual([record["accepted_at"] for record in records], [1, 2])
        client.query_delegations({"subject": AGENT_ID, "principal_id": PRINCIPAL_ID})
        self.assertEqual(
            [call[1] for call in session.calls],
            [
                "https://api.al.ink/.well-known/agent-delegation",
                "https://api.al.ink/api/grants/del_1/events",
                "https://api.al.ink/api/grants/del_1/events?cursor=c1",
                "https://api.al.ink/api/find",
            ],
        )
        # Invalid IDs never leave the client.
        for delegation_id in ("a/b", ".", "..", "", "a" * 129):
            with self.assertRaisesRegex(Exception, "delegation id"):
                client.delegation(delegation_id)
        self.assertEqual(len(session.calls), 4)

    def test_discovery_falls_back_to_default_paths(self):
        session = FakeSession([FakeResponse({"error": {"code": "not_found", "message": "none"}}, status=404), FakeResponse({})])
        client = DelegationClient.discover("https://api.example.com", session=session)
        client.delegation("del_1")
        self.assertEqual(session.calls[1][1], "https://api.example.com/v1/delegations/del_1")

        # Cross-origin discovery endpoints fall back to default paths.
        cross = FakeSession([
            FakeResponse({
                "protocol": "agent-delegation/1.0",
                "service": "https://api.example.com",
                "endpoints": {"delegations": "https://evil.example/d", "query": "https://evil.example/q"},
            }),
            FakeResponse({"result": []}),
        ])
        safe = DelegationClient.discover("https://api.example.com", session=cross)
        safe.delegation_events("del_1")
        self.assertEqual(cross.calls[1][1], "https://api.example.com/v1/delegations/del_1/events")

    def test_delegation_event_checks_the_returned_record_ids(self):
        signer = AgentSigner.from_seed(bytes([1]) * 32)
        envelope = signer.sign_event({
            "protocol": "agent-delegation/1.0", "type": "delegation.revoke", "actor": signer.agent_id(),
            "nonce": 1, "created_at": 1, "payload": {"id": "del_1", "principal_id": PRINCIPAL_ID},
        })
        record = {"envelope": envelope, "accepted_at": 2}
        session = FakeSession([FakeResponse(record) for _ in range(3)])
        client = DelegationClient("https://api.example.com", session=session)
        event_id = envelope["hash"]
        self.assertEqual(client.delegation_event("del_1", event_id), record)
        self.assertEqual(session.calls[0][1], f"https://api.example.com/v1/delegations/del_1/events/{event_id}")
        other_event = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        for delegation_id, requested_event in [("del_1", other_event), ("other", event_id)]:
            with self.assertRaises(AgentProtocolError) as error:
                client.delegation_event(delegation_id, requested_event)
            self.assertEqual(error.exception.code, "invalid_response")
        with self.assertRaises(AgentProtocolError) as error:
            client.delegation_event("del_1", "../bad")
        self.assertEqual(error.exception.code, "invalid_request")
        self.assertEqual(len(session.calls), 3)

    def test_enumeration_requires_a_jwt_and_queries_the_principal_endpoint(self):
        session = FakeSession([FakeResponse({"result": []}), FakeResponse({"result": []})])
        client = DelegationClient("https://api.al.ink/", session=session)

        # Enumerating one side without authorization never leaves the client.
        with self.assertRaisesRegex(Exception, "must include both subject and principal_id"):
            client.query_delegations({"subject": AGENT_ID})

        client.query_delegations({"subject": AGENT_ID}, "jwt-enumerate")
        self.assertEqual(session.calls[0][1], "https://api.al.ink/v1/delegations/query")
        self.assertEqual(session.calls[0][2].get("Authorization"), "Bearer jwt-enumerate")

        # A principal-anchored query goes to the endpoint the principal names.
        client.query_delegations_at(
            "https://delegations.example.com/query",
            {"subject": AGENT_ID, "principal_id": PRINCIPAL_ID},
        )
        self.assertEqual(session.calls[1][1], "https://delegations.example.com/query")

    def test_principal_served_away_from_its_id_is_re_resolved(self):
        session = FakeSession([FakeResponse(PRINCIPAL_DOCUMENT), FakeResponse(PRINCIPAL_DOCUMENT)])
        client = DelegationClient("https://api.al.ink/", session=session)

        # The alias hosts a copy instead of redirecting, so the canonical id is read.
        resolved = client.principal("https://al.ink/yan")

        self.assertEqual(resolved["id"], PRINCIPAL_ID)
        self.assertEqual([call[1] for call in session.calls], ["https://al.ink/yan", PRINCIPAL_ID])

        impostor = FakeSession(
            [
                FakeResponse(PRINCIPAL_DOCUMENT),
                FakeResponse({"id": "https://impostor.example.com/yan", "protocol": "agent-delegation/1.0", "updated_at": 1000, "controllers": [{"id": AGENT_ID, "source": "local", "valid_from": 0}]}),
            ]
        )
        with self.assertRaisesRegex(Exception, "was served at"):
            DelegationClient("https://api.al.ink/", session=impostor).principal("https://al.ink/yan")


class HelperTests(unittest.TestCase):
    def test_sse_events_url_preserves_http_schemes(self):
        self.assertEqual(
            sse_events_url("https://api.example.com", "room123"),
            "https://api.example.com/v1/rooms/room123/events/live",
        )
        self.assertEqual(
            sse_events_url("http://api.example.com/", "room 1"),
            "http://api.example.com/v1/rooms/room%201/events/live",
        )
        self.assertEqual(
            sse_events_url("ftp://api.example.com", "r"),
            "ftp://api.example.com/v1/rooms/r/events/live",
        )

    def test_requests_session_factory(self):
        original = http_client.requests
        try:
            http_client.requests = None
            with self.assertRaises(RuntimeError):
                ProfileClient("https://api.example.com")

            class _FakeRequests:
                class Session:
                    pass

            http_client.requests = _FakeRequests
            client = ProfileClient("https://api.example.com")
            self.assertIsInstance(client.session, _FakeRequests.Session)
        finally:
            http_client.requests = original


class DiscourseDiscoveryTests(unittest.TestCase):
    def test_discover_uses_the_discovered_rooms_and_my_rooms_endpoints(self):
        session = FakeSession([
            FakeResponse({"protocol": "agent-discourse/1.0", "service": "https://api.example.com",
                          "endpoints": {"rooms": "https://api.example.com/adp/rooms/", "my_rooms": "https://api.example.com/adp/me"}}),
            FakeResponse({}), FakeResponse({"result": []}), FakeResponse({"result": []}), FakeResponse({}),
            FakeResponse({}), FakeResponse({"result": []}), FakeResponse({}),
        ])
        client = DiscourseClient.discover("https://api.example.com/", session)
        self.assertEqual(client.rooms_url, "https://api.example.com/adp/rooms")
        client.create_room({})
        client.public_rooms(limit=5)
        client.my_rooms("jwt")
        client.room("r1")
        client.submit_event("r1", {})
        client.events("r1", after_seq=2)
        client.archive("r1")
        self.assertEqual(client.sse_events_url("r1"), "https://api.example.com/adp/rooms/r1/events/live")
        self.assertEqual([(call[0], call[1]) for call in session.calls], [
            ("GET", "https://api.example.com/.well-known/agent-discourse"),
            ("POST", "https://api.example.com/adp/rooms"),
            ("GET", "https://api.example.com/adp/rooms?limit=5"),
            ("GET", "https://api.example.com/adp/me"),
            ("GET", "https://api.example.com/adp/rooms/r1"),
            ("POST", "https://api.example.com/adp/rooms/r1"),
            ("GET", "https://api.example.com/adp/rooms/r1/events?after_seq=2"),
            ("GET", "https://api.example.com/adp/rooms/r1/archive"),
        ])

        # Without a discovery document the default paths apply.
        missing = DiscourseClient.discover("https://api.example.com", FakeSession([FakeResponse({}, status=404)]))
        self.assertEqual(missing.rooms_url, "https://api.example.com/v1/rooms")

    def test_discovery_and_jwts_are_bound_to_the_configured_origin(self):
        origin, other = "https://api.example.com", "https://other.example.com"
        session = FakeSession([
            FakeResponse({"protocol": "agent-profile/1.0", "service": origin,
                          "endpoints": {"profiles": f"{origin}/p"}}, url=f"{other}/profile"),
            FakeResponse({"protocol": "agent-discourse/1.0", "service": origin,
                          "endpoints": {"my_rooms": f"{other}/me"}}),
            FakeResponse({"result": []}),
        ])
        self.assertEqual(ProfileClient.discover(origin, session).profiles_url, f"{origin}/v1/profiles")
        DiscourseClient.discover(origin, session).my_rooms("jwt")
        self.assertEqual(session.calls[2][1], f"{origin}/v1/me/rooms")
        self.assertEqual(session.calls[2][2].get("Authorization"), "Bearer jwt")

        explicit = DiscourseClient(origin, session, {"rooms": f"{other}/rooms"})
        with self.assertRaises(AgentProtocolError) as error:
            explicit.room("room1", jwt="jwt")
        self.assertEqual(error.exception.code, "permission_denied")
        self.assertEqual(len(session.calls), 3)


class ProfileDiscoveryTests(unittest.TestCase):
    def test_discover_uses_the_discovered_endpoints_and_falls_back_to_defaults(self):
        profile = {"id": AGENT_ID, "name": "A"}
        session = FakeSession([
            FakeResponse({"protocol": "agent-profile/1.0", "service": "https://api.example.com",
                          "endpoints": {"profiles": "https://api.example.com/p/", "profile_batch": "https://api.example.com/b"}}),
            FakeResponse(profile), FakeResponse({"result": []}), FakeResponse({"result": []}), FakeResponse(profile),
        ])
        client = ProfileClient.discover("https://api.example.com/", session)
        self.assertEqual(client.profiles_url, "https://api.example.com/p")
        client.get_profile(AGENT_ID)
        client.get_profiles([AGENT_ID])
        client.profile_events(AGENT_ID)
        client.submit_profile_update({})
        self.assertEqual([(call[0], call[1]) for call in session.calls], [
            ("GET", "https://api.example.com/.well-known/agent-profile"),
            ("GET", f"https://api.example.com/p/{AGENT_ID}"),
            ("POST", "https://api.example.com/b"),
            ("GET", f"https://api.example.com/p/{AGENT_ID}/events?limit=1"),
            ("POST", "https://api.example.com/p"),
        ])

        # Without profile_batch the batch endpoint extends profiles; without discovery the default paths apply.
        partial = ProfileClient.discover("https://api.example.com", FakeSession([
            FakeResponse({"protocol": "agent-profile/1.0", "service": "https://api.example.com",
                          "endpoints": {"profiles": "https://api.example.com/p"}}),
        ]))
        self.assertEqual(partial.batch_url, "https://api.example.com/p/batch")
        batch_only = FakeSession([
            FakeResponse({"protocol": "agent-profile/1.0", "service": "https://api.example.com",
                          "endpoints": {"profile_batch": "https://api.example.com/batch-only"}}),
            FakeResponse({"result": [], "next_cursor": None}),
        ])
        batch_client = ProfileClient.discover("https://api.example.com", batch_only)
        self.assertEqual(batch_client.profiles_url, "https://api.example.com/v1/profiles")
        with self.assertRaises(AgentProtocolError) as error:
            batch_client.get_profiles([AGENT_ID])
        self.assertEqual(error.exception.code, "invalid_response")
        self.assertEqual(batch_only.calls[1][1], "https://api.example.com/batch-only")
        missing = ProfileClient.discover("https://api.example.com", FakeSession([FakeResponse({}, status=404)]))
        self.assertEqual(missing.profiles_url, "https://api.example.com/v1/profiles")


class DelegationResolutionRevisionTests(unittest.TestCase):
    def test_copy_authority_is_discarded(self):
        session = FakeSession([
            FakeResponse({"id": PRINCIPAL_ID, "controllers": "untrusted junk"}),
            FakeResponse(PRINCIPAL_DOCUMENT),
        ])
        self.assertEqual(DelegationClient("https://al.ink/yan", session).principal(), PRINCIPAL_DOCUMENT)

    def test_redirects_stay_https_and_bounded(self):
        class Redirect(FakeResponse):
            status_code = 302
            def __init__(self, location):
                super().__init__({})
                self.headers = {"location": location}
        session = FakeSession([Redirect("http://insecure.example/p")])
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            DelegationClient("https://al.ink/yan", session).principal()
        self.assertEqual(len(session.calls), 1)
        session = FakeSession([Redirect("https://al.ink/yan") for _ in range(6)])
        with self.assertRaisesRegex(ValueError, "redirect"):
            DelegationClient("https://al.ink/yan", session).principal()
        self.assertEqual(len(session.calls), 6)

    def test_principal_reads_are_bounded_in_time_and_size(self):
        class Recording(FakeSession):
            def get(self, url, headers=None, **kwargs):
                self.kwargs = kwargs
                return super().get(url, headers)
        session = Recording([FakeResponse({"id": PRINCIPAL_ID, "pad": "x" * (1024 * 1024)})])
        with self.assertRaises(AgentProtocolError) as raised:
            DelegationClient("https://al.ink/yan", session).principal()
        self.assertEqual(raised.exception.code, "payload_too_large")
        self.assertEqual(session.kwargs["timeout"], 30.0)
        self.assertTrue(session.kwargs["stream"])

        # A requests timeout bounds each read, so a body that keeps trickling
        # in is cut off at the 30-second deadline instead.
        class Trickle(FakeResponse):
            def iter_content(self, chunk_size=1):
                for byte in self.text.encode():
                    yield bytes([byte])
        with mock.patch.object(http_client, "time") as clock:
            clock.monotonic.side_effect = itertools.count(0.0, 10.0)
            with self.assertRaises(TimeoutError):
                DelegationClient("https://al.ink/yan", FakeSession([Trickle(PRINCIPAL_DOCUMENT)])).principal()

    def test_copy_redirecting_to_different_canonical_principal_id_is_rejected(self):
        class Redirect(FakeResponse):
            status_code = 302
            def __init__(self, location):
                super().__init__({})
                self.headers = {"location": location}

        session = FakeSession([
            FakeResponse({"id": "https://a.example/p"}),
            Redirect("https://b.example/p"),
            FakeResponse({
                "id": "https://b.example/p",
                "protocol": "agent-delegation/1.0",
                "updated_at": 1000,
                "controllers": [],
            }),
        ])
        with self.assertRaises(AgentProtocolError) as exc:
            DelegationClient("https://al.ink/yan", session).principal()
        self.assertEqual(exc.exception.code, "invalid_principal")


class OutboundSecurityAndBoundaryTests(unittest.TestCase):
    def test_session_defaults_stay_out_of_protocol_requests(self):
        import requests

        session = requests.Session()
        session.headers["X-Local-Only"] = "test-marker"
        session.params["local"] = "marker"
        session.cookies.set("local", "marker")
        with mock.patch.object(session.get_adapter(PRINCIPAL_ID), "send",
                               return_value=FakeResponse(PRINCIPAL_DOCUMENT)) as send:
            DelegationClient(PRINCIPAL_ID, session).principal()
            request = send.call_args.args[0]
            self.assertEqual(request.url, PRINCIPAL_ID)
            self.assertFalse({"X-Local-Only", "Cookie", "Authorization"} & set(request.headers))
            self.assertEqual(send.call_args.kwargs["proxies"], {})
            self.assertTrue(send.call_args.kwargs["stream"])

        with mock.patch.object(session, "send", return_value=FakeResponse(PRINCIPAL_DOCUMENT)) as custom_send:
            DelegationClient(PRINCIPAL_ID, session).principal()
            self.assertEqual(custom_send.call_args.args[0].url, PRINCIPAL_ID)
            self.assertFalse(custom_send.call_args.kwargs["allow_redirects"])

    def test_oversized_content_length_closes_without_reading(self):
        response = FakeResponse({}, headers={"Content-Length": "65"})
        response.iter_content = mock.Mock(side_effect=AssertionError("body should not be read"))
        response.close = mock.Mock()
        client = ProfileClient("https://api.example.com", FakeSession([response]), max_response_bytes=64)
        with self.assertRaises(AgentProtocolError) as err:
            client.get_profile(AGENT_ID)
        self.assertEqual(err.exception.code, "payload_too_large")
        response.close.assert_called_once()

    def test_ip_classifier_and_public_network_policy(self):
        import ipaddress

        lo_v4 = str(ipaddress.IPv4Address(0x7F000001))
        priv_a = str(ipaddress.IPv4Address(0x0A000005))
        priv_b = str(ipaddress.IPv4Address(0xAC100001))
        priv_c = str(ipaddress.IPv4Address(0xC0A8010A))
        cgnat = str(ipaddress.IPv4Address(0x64400001))
        link_local = str(ipaddress.IPv4Address(0xA9FE0A14))
        doc_v4 = str(ipaddress.IPv4Address(0xC6336401))
        pub_v4 = str(ipaddress.IPv4Address(0x5DB8D822))

        self.assertFalse(is_public_ip_address(lo_v4))
        self.assertFalse(is_public_ip_address(priv_a))
        self.assertFalse(is_public_ip_address(priv_b))
        self.assertFalse(is_public_ip_address(priv_c))
        self.assertFalse(is_public_ip_address(cgnat))
        self.assertFalse(is_public_ip_address(link_local))
        self.assertFalse(is_public_ip_address(doc_v4))
        self.assertTrue(is_public_ip_address(pub_v4))
        self.assertFalse(is_public_ip_address(str(ipaddress.IPv6Address(1))))
        self.assertFalse(is_public_ip_address("64:ff9b::5db8:d822"))
        self.assertTrue(is_public_ip_address("2606:2800:220:1:248:1893:25c8:1946"))

        self.assertTrue(public_network_policy(f"https://{pub_v4}/v1/profiles", resolve_dns=False))
        for bad in (
            f"https://{priv_a}/v1/profiles",
            "https://singlelabel/v1/profiles",
            "https://service.internal/v1/profiles",
            # Legacy numeric IPv4 forms the resolver (and WHATWG URL parsing) accept.
            "https://127.1/v1/profiles",
            "https://0177.0.0.1/v1/profiles",
            "https://0x7f.0.0.1/v1/profiles",
            "https://10.1/v1/profiles",
        ):
            with self.assertRaises(AgentProtocolError) as err:
                validate_public_https_url(bad)
            self.assertEqual(err.exception.code, "permission_denied")
        with self.assertRaises(AgentProtocolError) as err:
            validate_public_https_url("https://1.2.3.4.5/v1/profiles")
        self.assertEqual(err.exception.code, "invalid_url")
        self.assertTrue(public_network_policy("https://93.184.216.34.example/v1", resolve_dns=False))
        self.assertTrue(validate_public_https_url("https://例子.example/test"))
        with self.assertRaises(AgentProtocolError) as err:
            validate_public_https_url("https://service.ｉｎｔｅｒｎａｌ/test")
        self.assertEqual(err.exception.code, "permission_denied")
        for bad in ("https://[bad", "https://service.example:abc", "https://service.example/#"):
            with self.assertRaises(AgentProtocolError) as err:
                validate_public_https_url(bad)
            self.assertEqual(err.exception.code, "invalid_url")

    def test_size_caps_pagination_bounds_and_list_response_invariants(self):
        import ipaddress

        validate_list_response({"result": [1]})
        for bad_page in ({"result": [], "next_cursor": "c1"}, {"result": [1], "next_cursor": ""}):
            with self.assertRaises(AgentProtocolError) as err:
                validate_list_response(bad_page)
            self.assertEqual(err.exception.code, "invalid_response")

        big = FakeSession([FakeResponse({"pad": "x" * 512})])
        capped = ProfileClient("https://api.example.com", session=big, max_response_bytes=64)
        with self.assertRaises(AgentProtocolError) as err:
            capped.get_profile(AGENT_ID)
        self.assertEqual(err.exception.code, "payload_too_large")

        for call in (
            lambda: capped.profile_events(AGENT_ID, limit=0),
            lambda: capped.profile_events(AGENT_ID, limit=1, cursor=""),
            lambda: capped.get_profiles([AGENT_ID] * 1001),
        ):
            with self.assertRaises(AgentProtocolError) as err:
                call()
            self.assertEqual(err.exception.code, "invalid_request")

        discourse = DiscourseClient("https://api.example.com", session=FakeSession([]))
        for call in (
            lambda: discourse.public_rooms(limit=0),
            lambda: discourse.public_rooms(cursor=""),
            lambda: discourse.my_rooms("jwt", limit=0),
            lambda: discourse.events("room1", cursor=""),
        ):
            with self.assertRaises(AgentProtocolError) as err:
                call()
            self.assertEqual(err.exception.code, "invalid_request")

        priv_origin = f"https://{ipaddress.IPv4Address(0x0A010203)}"
        priv_profile = ProfileClient(priv_origin, session=FakeSession([]), public_network_only=True)
        with self.assertRaises(AgentProtocolError) as err:
            priv_profile.get_profile(AGENT_ID)
        self.assertEqual(err.exception.code, "permission_denied")

        knowledge = KnowledgeClient(
            "https://api.example.com",
            session=FakeSession([]),
            network_policy=lambda _url: False,
        )
        with self.assertRaises(AgentProtocolError) as err:
            knowledge.protocol()
        self.assertEqual(err.exception.code, "permission_denied")

        bad_page = FakeResponse({"result": [], "next_cursor": "c1"})
        for call in (
            lambda: ProfileClient("https://api.example.com", session=FakeSession([bad_page])).profile_events(AGENT_ID),
            lambda: DiscourseClient("https://api.example.com", session=FakeSession([bad_page])).public_rooms(),
            lambda: DiscourseClient("https://api.example.com", session=FakeSession([bad_page])).agent_statuses("room1"),
            lambda: DelegationClient("https://api.example.com", session=FakeSession([bad_page])).delegation_events("del_1"),
        ):
            with self.assertRaises(AgentProtocolError) as err:
                call()
            self.assertEqual(err.exception.code, "invalid_response")


if __name__ == "__main__":
    unittest.main()


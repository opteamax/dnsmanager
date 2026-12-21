"""Who is told what, over which channel, and what happens when that fails."""

import base64
import contextlib
import json
import logging
import socket
import threading
import time
from datetime import timedelta
from smtplib import SMTPRecipientsRefused
from unittest import mock

import requests
from celery.exceptions import SoftTimeLimitExceeded
from django.core import mail
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone, translation

from apps.accounts.models import Group, GroupMembership, User
from apps.core.exceptions import BackendError
from apps.core.models import AuditEntry
from apps.notifications import senders, service, tasks
from apps.notifications.events import EVENTS
from apps.notifications.models import Channel, Delivery
from apps.records import schedule
from apps.records import service as records
from apps.records.models import RecordSchedule
from apps.records.tests.test_service import Stubbed, rrset
from apps.tls.models import Certificate
from apps.tls.service import _record_failure
from apps.tls.tasks import check_expiry
from apps.zones.models import AccessLevel, Zone, ZoneAssignment

HOOK = "https://prod.example.net/workflows/1?sig=SIGNATURE"
MESSAGE = {"title": "Approval needed: example.com", "facts": [["Change", "<b>x</b> [a](http://b)"]],
           "lines": ["@room"], "url": "https://dns.example.com/approvals/1/", "open": "Open"}


def answer(status=200, body=None):
    response = requests.Response()
    response.status_code = status
    response._content, response._content_consumed = json.dumps(body or {}).encode(), True
    return response


def channel(kind="matrix", secret="TOKEN", events=tuple(EVENTS), **fields):
    if kind == "matrix":
        fields = {"homeserver": "https://matrix.example.com", "room_id": "!r/1:example.com",
                  **fields}
    made = Channel(name=fields.pop("name", kind), kind=kind, events=list(events), **fields)
    made.secret = "" if kind == "email" else secret
    made.save()
    return made


class Base(Stubbed, TestCase):
    def setUp(self):
        super().setUp()
        patcher = mock.patch("apps.notifications.service._queue")
        patcher.start()
        self.addCleanup(patcher.stop)

    def events(self):
        return list(Delivery.objects.order_by("pk").values_list("event", flat=True))


@override_settings(PUBLIC_URL="https://dns.example.com")
class ApprovalTests(Base):
    zone_fields = {"approval_required": True}

    def setUp(self):
        super().setUp()
        for user in (self.admin, self.approver, self.editor):
            User.objects.filter(pk=user.pk).update(email=f"{user.username}@example.com")
            user.refresh_from_db()

    def request(self, user=None):
        records.add_record(user or self.editor, self.zone, name="www", rtype="A",
                           content="192.0.2.1")
        return self.zone.change_requests.latest("pk")

    def mailed(self):
        return sorted(Delivery.objects.values_list("recipient", flat=True))

    def test_a_waiting_change_is_reported_with_a_link(self):
        channel()
        request = self.request()
        message = Delivery.objects.get().message
        self.assertEqual(message["title"], "Approval needed: example.com")
        self.assertIn(["Requested by", "editor"], message["facts"])
        self.assertEqual(message["url"], f"https://dns.example.com/approvals/{request.pk}/")

    def test_the_zone_goes_along_for_machines(self):
        channel()
        self.request()
        self.assertEqual(Delivery.objects.get().message["zone"], "example.com.")

    def test_the_message_is_in_the_language_of_the_channel(self):
        channel(language="de")
        self.request()
        # Holds whether or not the catalogue has been compiled.
        with translation.override("de"):
            self.assertEqual(Delivery.objects.get().title,
                             EVENTS["approval_requested"].title % {"zone": "example.com"})

    def test_approvers_get_mail_and_the_requester_does_not(self):
        channel("email", include_people=True)
        group = Group.objects.create(name="Network")
        ZoneAssignment.objects.create(zone=self.zone, group=group, level=AccessLevel.APPROVE)
        for name, active in (("ann", True), ("bob", True), ("gone", False)):
            user = User.objects.create(username=name, email=f"{name}@example.com",
                                       is_active=active)
            GroupMembership.objects.create(group=group, user=user)
        # No longer let in by the identity provider.
        GroupMembership.objects.create(group=group, user=User.objects.create(
            username="out", email="out@example.com", auth_provider="oidc",
            access_suspended_at=timezone.now()))
        ZoneAssignment.objects.create(zone=self.zone, user=User.objects.get(username="ann"),
                                      level=AccessLevel.MANAGE)
        self.request(User.objects.get(username="ann"))
        self.assertEqual(self.mailed(), ["bob@example.com"])

    def test_administrators_are_asked_where_nobody_else_can_approve(self):
        channel("email", include_people=True)
        self.request()
        self.assertEqual(self.mailed(), ["admin@example.com", "approver@example.com"])

    def test_one_mail_per_address(self):
        channel("email", include_people=True, recipients="Admin@example.com\nteam@example.com")
        channel("email", name="second", recipients="team@example.com")
        self.request()
        self.assertEqual(self.mailed(),
                         ["Admin@example.com", "approver@example.com", "team@example.com"])

    def test_the_requester_hears_of_the_decision(self):
        channel("email", include_people=True,
                events=["change_approved", "change_rejected", "change_failed"])
        records.approve_change(self.approver, self.request())
        records.reject_change(self.approver, self._other(), "not now")
        self.assertEqual(self.events(), ["change_approved", "change_rejected"])
        self.assertEqual(set(self.mailed()), {"editor@example.com"})
        self.assertIn(["Comment", "not now"], Delivery.objects.get(event="change_rejected")
                      .message["facts"])

    def _other(self):
        records.add_record(self.editor, self.zone, name="b", rtype="A", content="192.0.2.2")
        return self.zone.change_requests.latest("pk")

    def test_a_failure_is_reported_without_what_the_backend_said(self):
        channel()
        request = self.request()
        with mock.patch.object(self.pdns, "patch_rrsets",
                               side_effect=BackendError("http://internal refused")), \
                self.assertRaises(BackendError):
            records.approve_change(self.approver, request)
        self.assertEqual(self.events(), ["approval_requested", "change_failed"])
        self.assertNotIn("internal", json.dumps(Delivery.objects.latest("pk").message))

    def test_somebody_who_lost_access_is_not_told(self):
        channel("email", include_people=True, events=["change_rejected"])
        request = self.request()
        self.zone.assignments.all().delete()
        records.reject_change(self.approver, request)
        self.assertEqual(self.mailed(), [])

    def test_only_what_the_channel_asks_for(self):
        channel(events=["record_expired"])
        channel(name="off", enabled=False)
        team = Group.objects.create(name="Team")
        channel(name="team", group=team)
        self.request()
        self.assertEqual(self.events(), [])
        ZoneAssignment.objects.create(zone=self.zone, group=team, level=AccessLevel.READ)
        self._other()
        self.assertEqual(self.events(), ["approval_requested"])

    def test_no_change_fails_because_of_its_message(self):
        channel()
        with mock.patch("apps.notifications.service._message", side_effect=RuntimeError), \
                self.assertLogs("apps.notifications.service", "ERROR"):
            request = self.request()
        self.assertTrue(request.is_open)


class ScheduleTests(Base):
    def setUp(self):
        super().setUp()
        patcher = mock.patch("apps.records.schedule._queue_upcoming", return_value=0)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.now = timezone.now()

    def run_at(self, when):
        with self.captureOnCommitCallbacks(execute=True):
            schedule.run_due(now=when)

    def test_records_that_start_and_end_together_are_one_message_each(self):
        channel()
        for number in range(3):
            records.add_record(self.editor, self.zone, name=f"h{number}", rtype="A",
                               content="192.0.2.1",
                               window={"active_from": self.now + timedelta(hours=1),
                                       "expires_at": self.now + timedelta(hours=2)})
        self.assertEqual(self.events(), [])
        self.run_at(self.now + timedelta(hours=1, seconds=1))
        self.run_at(self.now + timedelta(hours=2, seconds=1))
        self.assertEqual(self.events(), ["record_activated", "record_expired"])
        self.assertEqual(len(Delivery.objects.first().message["lines"]), 3)

    def test_a_record_that_outlives_its_end_is_reported_once(self):
        channel()
        self.pdns.rrsets.append(rrset("www.example.com.", "A", "192.0.2.1"))
        schedule.set_expiry(self.editor, self.zone,
                            self.ref("www.example.com.", "A", "192.0.2.1"), {"valid_for": "1h"})
        with mock.patch.object(self.pdns, "patch_rrsets", side_effect=BackendError("down")), \
                self.assertLogs("dnsmanager.errors", "ERROR"):
            for minute in range(schedule.MAX_ATTEMPTS + 3):
                self.run_at(self.now + timedelta(hours=1, minutes=minute, seconds=5))
        self.assertEqual(self.events(), ["schedule_failed"])
        self.assertEqual(AuditEntry.objects.filter(action="record_schedule_failed").count(), 1)
        self.assertEqual(RecordSchedule.objects.get().state, "active")

    def test_long_lists_are_cut(self):
        channel()
        service.notify("record_expired", zone=self.zone, lines=["x" * 900] * 50)
        lines = Delivery.objects.get().message["lines"]
        self.assertEqual((len(lines), len(lines[0])), (service.MAX_LINES + 1, service.MAX_TEXT))
        self.assertIn("30", lines[-1])
        # Microsoft's limit, in the worst case of three-byte characters.
        payload = senders.teams_payload({**MESSAGE, "lines": ["€" * 300] * 21})
        self.assertLess(len(json.dumps(payload, ensure_ascii=False).encode()), 28_000)


class CertificateTests(Base):
    def setUp(self):
        super().setUp()
        self.certificate = Certificate.objects.create(
            name="web", primary_domain="example.com", mode=Certificate.Mode.UPLOAD,
            not_after=timezone.now() + timedelta(days=5), state=Certificate.State.EXPIRING)

    def test_expiry_is_reported_once(self):
        channel()
        channel(name="team", group=Group.objects.create(name="Team"))
        with mock.patch("apps.tls.service.refresh_all_states", return_value={}):
            check_expiry()
            check_expiry()
        self.assertEqual(self.events(), ["certificate_expiring"])

    def test_a_failure_somebody_is_watching_is_not(self):
        channel()
        _record_failure(self.certificate, BackendError("secret detail"), self.admin)
        self.assertEqual(self.events(), [])
        _record_failure(self.certificate, BackendError("secret detail"), None)
        self.assertEqual(self.events(), ["certificate_failed"])
        self.assertNotIn("secret detail", json.dumps(Delivery.objects.get().message))


class SenderTests(TestCase):
    def test_matrix(self):
        with mock.patch("requests.Session.request", return_value=answer()) as request:
            senders.send(channel(), MESSAGE, token="t1")
        (method, url), kwargs = request.call_args
        self.assertEqual((method, url), ("PUT", (
            "https://matrix.example.com/_matrix/client/v3/rooms/!r%2F1%3Aexample.com"
            "/send/m.room.message/t1").replace("!", "%21")))
        self.assertEqual(kwargs["headers"], {"Authorization": "Bearer TOKEN"})
        self.assertFalse(kwargs["allow_redirects"])
        self.assertEqual(kwargs["json"]["m.mentions"], {})
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", kwargs["json"]["formatted_body"])

    def test_teams_gets_text_runs_not_markdown(self):
        with mock.patch("requests.Session.request", return_value=answer(202)) as request:
            senders.send(channel("teams", HOOK), MESSAGE)
        self.assertEqual(request.call_args.args, ("POST", HOOK))
        card = request.call_args.kwargs["json"]["attachments"][0]["content"]
        self.assertEqual({block["type"] for block in card["body"]}, {"RichTextBlock"})
        self.assertEqual(card["actions"][0]["url"], MESSAGE["url"])

    def test_errors_do_not_name_the_secret_url(self):
        teams = channel("teams", HOOK)
        for result in ({"side_effect": requests.ConnectionError(f"refused: {HOOK}")},
                       {"return_value": answer(500)}, {"return_value": answer(302)}):
            with mock.patch("requests.Session.request", **result), \
                    self.assertRaises(senders.SendError) as caught:
                senders.send(teams, MESSAGE)
            self.assertNotIn("SIGNATURE", str(caught.exception))
            self.assertIn("prod.example.net", str(caught.exception))

    def test_what_is_worth_another_attempt(self):
        for status, permanent in ((429, False), (503, False), (401, True), (404, True)):
            with self.subTest(status), self.assertRaises(senders.SendError) as caught, \
                    mock.patch("requests.Session.request", return_value=answer(
                        status, {"errcode": "M_X", "error": "because"})):
                senders.send(Channel(kind="matrix", homeserver="https://m.example.com",
                                     room_id="!r", secret_encrypted=channel(
                                         name=str(status)).secret_encrypted), MESSAGE, token="t")
            self.assertEqual(caught.exception.permanent, permanent)
            self.assertIn("M_X because", str(caught.exception))

    def test_webhook(self):
        hook = channel("webhook", HOOK, name="hook")
        message = {**MESSAGE, "zone": "example.com."}
        created = timezone.now().replace(microsecond=0)
        with mock.patch("requests.Session.request", return_value=answer(204)) as request:
            senders.send(hook, message, token="t1", event="approval_requested", created=created)
        self.assertEqual(request.call_args.args, ("POST", HOOK))
        kwargs = request.call_args.kwargs
        self.assertFalse(kwargs["allow_redirects"])
        self.assertEqual(kwargs["headers"]["Content-Type"], "application/json")
        self.assertEqual(kwargs["headers"]["webhook-id"], "msg_t1")
        self.assertNotIn("webhook-signature", kwargs["headers"])
        body = json.loads(kwargs["data"])
        self.assertEqual(body["type"], "approval_requested")
        self.assertEqual(timezone.datetime.fromisoformat(body["timestamp"]), created)
        self.assertEqual(body["data"]["zone"], "example.com.")
        self.assertEqual(body["data"]["facts"], [{"label": "Change",
                                                  "value": "<b>x</b> [a](http://b)"}])
        self.assertEqual(body["data"]["url"], MESSAGE["url"])

    def test_webhook_signature_follows_standard_webhooks(self):
        # The example of the specification's reference implementations.
        headers = senders.webhook_headers(
            b'{"test": 2432232314}', "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw",
            "msg_p5jXN8AQM9LWM0D4loKWxJek", 1614265330)
        self.assertEqual(headers["webhook-signature"],
                         "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=")

    def test_a_signed_webhook_is_signed_on_what_is_sent(self):
        hook = channel("webhook", HOOK, name="hook")
        hook.signing_key = "a key of more than sixteen bytes"
        with mock.patch("requests.Session.request", return_value=answer()) as request:
            senders.send(hook, MESSAGE, token="t1")
        kwargs = request.call_args.kwargs
        headers = kwargs["headers"]
        expected = senders.webhook_headers(kwargs["data"], hook.signing_key, "msg_t1",
                                           int(headers["webhook-timestamp"]))
        self.assertEqual(headers["webhook-signature"], expected["webhook-signature"])

    def test_a_webhook_whose_key_is_lost_is_not_sent_unsigned(self):
        hook = channel("webhook", HOOK, name="hook", signing_key_encrypted="unreadable")
        with mock.patch("requests.Session.request") as request, \
                self.assertRaises(senders.SendError) as caught:
            senders.send(hook, MESSAGE, token="t1")
        request.assert_not_called()
        self.assertTrue(caught.exception.permanent)

    @override_settings(EMAIL_HOST="mail.example.com", DEFAULT_FROM_EMAIL="dns@example.com")
    def test_email(self):
        senders.send(channel("email"), MESSAGE, recipient="ann@example.com")
        sent = mail.outbox[0]
        self.assertEqual(sent.subject, "[dnsmanager] Approval needed: example.com")
        self.assertEqual((sent.from_email, sent.to), ("dns@example.com", ["ann@example.com"]))
        self.assertIn(MESSAGE["url"], sent.body)

    def test_email_without_a_server(self):
        with self.assertRaises(senders.SendError) as caught:
            senders.send(channel("email"), MESSAGE, recipient="ann@example.com")
        self.assertTrue(caught.exception.permanent)

    @override_settings(EMAIL_HOST="mail.example.com", DEFAULT_FROM_EMAIL="dns@example.com")
    def test_a_greylisted_recipient_is_tried_again(self):
        for code, permanent in ((451, False), (550, True)):
            refused = SMTPRecipientsRefused({"ann@example.com": (code, b"no")})
            with mock.patch("apps.notifications.senders.EmailMessage.send", side_effect=refused), \
                    self.assertRaises(senders.SendError) as caught:
                senders.send(Channel(kind="email"), MESSAGE, recipient="ann@example.com")
            self.assertEqual(caught.exception.permanent, permanent)


def serving(respond):
    """A receiver on a real socket. ``respond`` gets each connection."""
    listener = socket.create_server(("127.0.0.1", 0))

    def run():
        while True:
            try:
                connection, _address = listener.accept()
            except OSError:
                return
            with connection, contextlib.suppress(OSError):
                connection.recv(65536)
                respond(connection)

    threading.Thread(target=run, daemon=True).start()
    return listener, f"http://127.0.0.1:{listener.getsockname()[1]}/hook?sig=SIGNATURE"


class ExchangeTests(TestCase):
    """What a receiver can do to whoever talks to it."""

    def post(self, respond):
        listener, url = serving(respond)
        self.addCleanup(listener.close)
        return senders.send(channel("webhook", url), MESSAGE, token="t")

    @staticmethod
    def trickle(connection):
        for _byte in range(200):
            connection.sendall(b"x")
            time.sleep(0.05)

    def test_an_answer_that_trickles_in_ends_at_the_deadline(self):
        def headers(connection):
            connection.sendall(b"HTTP/1.1 500 X\r\nX-Slow: ")
            self.trickle(connection)

        def body(connection):
            connection.sendall(b"HTTP/1.1 500 X\r\nContent-Length: 200\r\n\r\n")
            self.trickle(connection)

        for respond in (headers, body):
            started = time.monotonic()
            with self.subTest(respond.__name__), mock.patch.object(senders, "DEADLINE", 0.4), \
                    self.assertRaises(senders.SendError) as caught:
                self.post(respond)
            Channel.objects.all().delete()
            self.assertLess(time.monotonic() - started, 3)
            self.assertTrue(caught.exception.target)

    def stall_tls(self, connection):
        # The start of a handshake message that never gets complete.
        connection.sendall(b"\x16\x03\x03\x40\x00\x02\x00\x3f\xfc")
        self.trickle(connection)

    def test_the_deadline_covers_the_tls_handshake(self):
        listener, url = serving(self.stall_tls)
        self.addCleanup(listener.close)
        started = time.monotonic()
        with mock.patch.object(senders, "DEADLINE", 0.4), \
                self.assertRaises(senders.SendError) as caught:
            senders.send(channel("webhook", url.replace("http:", "https:")), MESSAGE, token="t")
        self.assertLess(time.monotonic() - started, 3)
        self.assertTrue(caught.exception.target)
        self.assertIn("Timeout", str(caught.exception))

    def test_a_mail_server_that_trickles_ends_at_the_deadline(self):
        def starttls(connection):
            for reply in (b"250-x\r\n250 STARTTLS\r\n", b"220 go\r\n"):
                connection.sendall(reply)
                connection.recv(65536)
            self.stall_tls(connection)

        def serve(listener, respond):
            with contextlib.suppress(OSError):
                connection, _address = listener.accept()
                with connection:
                    respond(connection)

        def greeted(respond):
            def run(connection):
                connection.sendall(b"220 x\r\n")
                connection.recv(65536)
                respond(connection)
            return run

        for name, respond, tls in (("greeting", self.trickle, {}),
                                   ("answer", greeted(self.trickle), {}),
                                   ("starttls", greeted(starttls), {"EMAIL_USE_TLS": True}),
                                   ("smtps", self.stall_tls, {"EMAIL_USE_SSL": True})):
            listener = socket.create_server(("127.0.0.1", 0))
            self.addCleanup(listener.close)
            threading.Thread(target=serve, args=(listener, respond), daemon=True).start()
            options = {"EMAIL_USE_TLS": False, "EMAIL_USE_SSL": False, "EMAIL_HOST_USER": "",
                       "EMAIL_BACKEND": "django.core.mail.backends.smtp.EmailBackend",
                       "EMAIL_HOST": "127.0.0.1", "EMAIL_PORT": listener.getsockname()[1],
                       "DEFAULT_FROM_EMAIL": "dns@example.com", **tls}
            started = time.monotonic()
            with self.subTest(name), override_settings(**options), \
                    mock.patch.object(senders, "MAIL_DEADLINE", 0.4), \
                    self.assertRaises(senders.SendError) as caught:
                senders.send(channel("email", name=name), MESSAGE, recipient="ops@example.com")
            self.assertLess(time.monotonic() - started, 3)
            self.assertTrue(caught.exception.target)
            self.assertIn("Timeout", str(caught.exception))

    def test_an_endless_answer_is_not_read(self):
        sent = []

        def endless(status):
            def respond(connection):
                connection.sendall(b"HTTP/1.1 %d X\r\n\r\n" % status)
                for _block in range(2000):
                    connection.sendall(b"x" * 65536)
                    sent.append(65536)
            return respond

        self.post(endless(200))
        Channel.objects.all().delete()
        with self.assertRaises(senders.SendError):
            self.post(endless(404))
        self.assertLess(sum(sent), 50 * 1024 * 1024)

    def test_the_log_does_not_name_the_secret_url(self):
        def malformed(connection):
            connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nno header\r\n\r\n")

        with self.assertLogs(level="DEBUG") as logs:
            logging.getLogger().debug("so that there is one")
            self.post(malformed)
        self.assertNotIn("SIGNATURE", str(logs.output))
        with self.assertLogs("urllib3.connectionpool", "DEBUG"):  # of anybody else
            logging.getLogger("urllib3.connectionpool").debug("GET /zones")

    def test_what_cannot_be_sent_is_an_error_and_no_crash(self):
        matrix = channel("matrix", "tok\u201cen", name="token")
        for made in (matrix, channel("webhook", "https://a..b/x", name="label"),
                     channel("webhook", "https://[abc", name="bracket"),
                     channel("webhook", "https://x.invalid:99999/", name="port")):
            with self.subTest(made.name), self.assertRaises(senders.SendError) as caught:
                if made is matrix:
                    listener, url = serving(lambda connection: None)
                    self.addCleanup(listener.close)
                    made.homeserver = url.split("/hook")[0]
                senders.send(made, MESSAGE, token="t")
            self.assertTrue(caught.exception.permanent)


class DeliveryTests(TestCase):
    def setUp(self):
        self.channel = channel()
        self.delivery = self.file()
        patcher = mock.patch("apps.notifications.service._queue")
        self.queue = patcher.start()
        self.addCleanup(patcher.stop)

    def file(self, **fields):
        return Delivery.objects.create(**{"channel": self.channel, "event": "record_expired",
                                          "message": MESSAGE, **fields})

    def later(self):
        """The time of the next attempt has come, whatever put it off."""
        Delivery.objects.filter(state="pending").update(next_attempt_at=timezone.now())
        Channel.objects.update(retry_at=None, busy_until=None)

    def attempt(self, **result):
        self.later()
        with mock.patch("apps.notifications.senders.send", **result) as send:
            service.deliver(self.channel.pk)
        self.delivery.refresh_from_db()
        self.channel.refresh_from_db()
        return send

    def test_the_sender_learns_event_and_time(self):
        kwargs = self.attempt().call_args.kwargs
        self.assertEqual((kwargs["event"], kwargs["created"]),
                         ("record_expired", self.delivery.created_at))

    def test_sent_once(self):
        self.attempt()
        self.assertEqual(self.delivery.state, "sent")
        self.attempt().assert_not_called()

    def test_one_worker_per_channel_until_its_lease_ends(self):
        Channel.objects.update(busy_until=timezone.now() + service.LEASE)
        with mock.patch("apps.notifications.senders.send") as send:
            self.assertEqual(service.deliver(self.channel.pk), 0)
            service.queue_due()
            send.assert_not_called()
            self.queue.assert_called_once_with([])
            Channel.objects.update(busy_until=timezone.now())
            self.assertEqual(service.deliver(self.channel.pk), 1)
        self.channel.refresh_from_db()
        self.assertIsNone(self.channel.busy_until)

    def test_the_lease_outlasts_the_task(self):
        self.assertLess(tasks.deliver.soft_time_limit, tasks.deliver.time_limit)
        self.assertLess(tasks.deliver.time_limit, service.LEASE.total_seconds())

    def test_a_late_worker_leaves_the_lease_of_the_next_alone(self):
        others = timezone.now() + timedelta(hours=1)

        def send(*args, **kwargs):
            Channel.objects.update(busy_until=others)

        self.attempt(side_effect=send)
        self.assertEqual(self.channel.busy_until, others)

    def test_messages_go_out_in_order_and_in_turns(self):
        for number in range(3):
            self.file(message={**MESSAGE, "title": str(number)})
        titles = [call.args[1]["title"] for call in self.attempt().call_args_list]
        self.assertEqual(titles, [MESSAGE["title"], "0", "1", "2"])
        self.queue.assert_not_called()

        self.file()
        self.file()
        with mock.patch.object(service, "TURN", timedelta(0)):
            self.attempt().assert_not_called()
        self.queue.assert_called_once_with([self.channel.pk])

    def test_a_dead_target_costs_one_attempt_however_much_waits(self):
        others = [self.file() for _number in range(5)]
        down = senders.SendError("down", target=True, blameless=True)
        with self.assertLogs("apps.notifications.service", "WARNING"):
            self.attempt(side_effect=down).assert_called_once()
        self.assertGreater(self.channel.retry_at, timezone.now())
        self.assertEqual({d.last_error for d in Delivery.objects.all()}, {"down"})
        with mock.patch("apps.notifications.senders.send") as send:
            service.deliver(self.channel.pk)
        send.assert_not_called()
        # It is back: everything goes out, the oldest first.
        self.assertEqual(self.attempt().call_count, 6)
        self.assertEqual((self.channel.failures, self.channel.retry_at), (0, None))
        self.assertFalse(Delivery.objects.filter(pk__in=[d.pk for d in others])
                         .exclude(state="sent").exists())

    def test_a_dead_target_is_given_up_after_a_day(self):
        young = self.file()
        down = senders.SendError("down", target=True, blameless=True)
        with self.assertLogs("apps.notifications.service", "WARNING"):
            for _attempt in range(12):
                self.attempt(side_effect=down)
            self.assertEqual(self.delivery.state, "pending")
            Delivery.objects.filter(pk=self.delivery.pk).update(
                created_at=timezone.now() - service.GIVE_UP_AFTER)
            self.attempt(side_effect=down)
        young.refresh_from_db()
        self.assertEqual((self.delivery.state, self.delivery.last_error, young.state),
                         ("failed", "down", "pending"))

    def test_a_message_the_receiver_fails_on_does_not_block_the_rest(self):
        self.file(message={**MESSAGE, "title": "fine"})

        def send(_channel, message, **kwargs):
            if message["title"] != "fine":
                raise senders.SendError("500", target=True)

        with self.assertLogs("apps.notifications.service", "WARNING"):
            self.attempt(side_effect=send)
            # The channel is due again before that message is.
            Delivery.objects.filter(pk=self.delivery.pk).update(
                next_attempt_at=timezone.now() + timedelta(hours=4))
            Channel.objects.update(retry_at=None)
            with mock.patch("apps.notifications.senders.send", side_effect=send):
                service.deliver(self.channel.pk)
        self.assertEqual(set(Delivery.objects.values_list("state", "attempts")),
                         {("pending", 1), ("sent", 1)})

    def test_a_single_recipient_does_not_hold_up_the_others(self):
        self.file()
        greylisted = [senders.SendError("later"), None]
        with self.assertLogs("apps.notifications.service", "WARNING"):
            self.assertEqual(self.attempt(side_effect=greylisted).call_count, 2)
        self.assertEqual(self.delivery.state, "pending")
        self.assertGreater(self.delivery.next_attempt_at, timezone.now())
        self.assertIsNone(self.channel.retry_at)

    def test_retries_end(self):
        with self.assertLogs("apps.notifications.service", "WARNING"):
            for _attempt in range(service.MAX_ATTEMPTS):
                self.assertEqual(self.delivery.state, "pending")
                self.attempt(side_effect=senders.SendError("later"))
        self.assertEqual((self.delivery.state, self.delivery.last_error), ("failed", "later"))

    def test_attempts_that_kill_the_worker_end_too(self):
        class Killed(BaseException):
            pass

        for _attempt in range(service.MAX_ATTEMPTS):
            with self.assertRaises(Killed):
                self.attempt(side_effect=Killed)
        self.attempt().assert_not_called()
        self.assertEqual(self.delivery.state, "failed")

    def test_an_attempt_that_runs_out_of_time_puts_the_channel_off(self):
        second = self.file()
        send = self.attempt(side_effect=SoftTimeLimitExceeded())
        self.assertEqual((send.call_count, self.delivery.attempts), (1, 1))
        self.assertEqual((self.channel.failures, self.channel.busy_until), (1, None))
        self.assertGreater(self.channel.retry_at, timezone.now())
        second.refresh_from_db()
        self.assertEqual((second.state, second.attempts), ("pending", 0))

    def test_what_the_receiver_says_can_be_stored(self):
        self.later()
        reply = answer(400, {"error": "bad\x00input \ud800\n<now>"})
        with mock.patch("requests.Session.request", return_value=reply):
            service.deliver(self.channel.pk)
        self.delivery.refresh_from_db()
        self.assertEqual(self.delivery.state, "failed")
        self.assertIn("bad input ? <now>", self.delivery.last_error)

    def test_a_permanent_error_is_not_retried(self):
        with self.assertLogs("apps.notifications.service", "WARNING"):
            self.attempt(side_effect=senders.SendError("gone", permanent=True))
        self.assertEqual(self.delivery.state, "failed")

    def test_a_channel_switched_off_meanwhile_sends_nothing(self):
        Channel.objects.update(enabled=False)
        with self.assertLogs("apps.notifications.service", "WARNING"):
            self.attempt().assert_not_called()
        self.assertEqual(self.delivery.state, "failed")

    def test_who_was_removed_meanwhile_gets_nothing(self):
        zone = Zone.objects.create(name="example.com.")
        message = {**MESSAGE, "zone": zone.name}
        ann = User.objects.create(username="ann", email="ann@example.com")
        access = ZoneAssignment.objects.create(zone=zone, user=ann, level=AccessLevel.READ)
        self.channel = channel("email", name="mail", include_people=True,
                               recipients="team@example.com")
        self.file(message=message, recipient="team@example.com")
        self.file(message=message, recipient="old@example.com")
        self.file(message=message, recipient=ann.email, user=ann)
        send = self.attempt()
        self.assertEqual([c.kwargs["recipient"] for c in send.call_args_list],
                         ["team@example.com", "ann@example.com"])
        self.file(message=message, recipient=ann.email, user=ann)
        access.delete()
        self.attempt().assert_not_called()

        team = Group.objects.create(name="Team")
        self.channel = channel(name="team", group=team)
        self.file(message=message)
        self.attempt().assert_not_called()
        self.assertEqual(Delivery.objects.filter(state="failed").count(), 3)

    def test_the_periodic_run_queues_what_is_due_and_clears_the_old(self):
        later = self.file(next_attempt_at=timezone.now() + timedelta(hours=1))
        self.file()
        idle = channel(name="idle")
        waiting = self.file(channel=idle, next_attempt_at=timezone.now() + timedelta(hours=1))
        old = self.file(state="sent")
        Delivery.objects.filter(pk=old.pk).update(created_at=timezone.now() - timedelta(days=31))
        service.queue_due()
        self.queue.assert_called_once_with([self.channel.pk])
        kept = set(Delivery.objects.all())
        self.assertLessEqual({self.delivery, later, waiting}, kept)
        self.assertNotIn(old, kept)

    def test_saving_a_channel_tries_it_again_and_leaves_a_running_worker_alone(self):
        stale = Channel.objects.get(pk=self.channel.pk)
        busy = timezone.now() + service.LEASE
        Channel.objects.update(busy_until=busy, failures=4, retry_at=busy)
        service.save_channel(stale)
        self.channel.refresh_from_db()
        self.assertEqual((self.channel.busy_until, self.channel.failures, self.channel.retry_at),
                         (busy, 0, None))


class InterfaceTests(TestCase):
    def setUp(self):
        self.admin = User.objects.create(username="admin", is_dns_admin=True,
                                         email="admin@example.com")
        self.client.force_login(self.admin)

    def post(self, view, *args, **data):
        return self.client.post(reverse(f"notifications:{view}", args=args),
                                {"language": "en", "enabled": "on", "name": "ops",
                                 "events": ["approval_requested"], **data})

    def test_only_administrators(self):
        existing = channel()
        self.client.force_login(User.objects.create(username="bob"))
        for name, args in (("list", []), ("create", ["email"]), ("edit", [existing.pk])):
            self.assertEqual(self.client.get(reverse(f"notifications:{name}", args=args))
                             .status_code, 302)
        for name in ("edit", "test", "delete"):
            self.assertEqual(self.post(name, existing.pk).status_code, 302)
        self.assertEqual(Channel.objects.get().name, "matrix")

    def test_a_secret_is_stored_encrypted_kept_and_never_shown(self):
        self.post("create", "teams", secret=HOOK)
        made = Channel.objects.get()
        self.assertEqual(made.secret, HOOK)
        self.assertNotIn("SIGNATURE", made.secret_encrypted)
        self.post("edit", made.pk, name="renamed", secret="")
        made.refresh_from_db()
        self.assertEqual((made.name, made.secret), ("renamed", HOOK))
        for name, args in (("list", []), ("edit", [made.pk])):
            self.assertNotContains(self.client.get(reverse(f"notifications:{name}", args=args)),
                                   "SIGNATURE")
        self.assertNotIn("SIGNATURE", str(list(AuditEntry.objects.values())))

    def test_the_forms_name_their_fields(self):
        for kind, texts in (("teams", ["Webhook URL"]), ("matrix", ["Access token"]),
                            ("webhook", [">URL", "Signs every request"])):
            page = self.client.get(reverse("notifications:create", args=[kind]))
            for text in (*texts, "never shown again"):
                self.assertContains(page, text)
            if kind != "matrix":
                self.assertNotContains(page, "Access token")

    def test_a_webhook_and_its_signing_key(self):
        key = "whsec_" + base64.b64encode(b"K" * 24).decode()
        self.post("create", "webhook", secret=HOOK, signing_key=key)
        made = Channel.objects.get()
        self.assertEqual((made.kind, made.secret, made.signing_key), ("webhook", HOOK, key))
        self.assertEqual(made.target, "prod.example.net")
        self.assertNotIn(key, made.signing_key_encrypted)
        self.post("edit", made.pk, secret="", signing_key="")
        made.refresh_from_db()
        self.assertEqual((made.secret, made.signing_key), (HOOK, key))
        for name, args in (("list", []), ("edit", [made.pk])):
            page = self.client.get(reverse(f"notifications:{name}", args=args))
            self.assertNotContains(page, "SIGNATURE")
            self.assertNotContains(page, key)
        self.assertNotIn(key, str(list(AuditEntry.objects.values())))
        self.post("edit", made.pk, remove_signing_key="on")
        made.refresh_from_db()
        self.assertEqual((made.secret, made.signing_key_encrypted), (HOOK, ""))

    def test_a_token_does_not_follow_to_another_homeserver(self):
        made = channel()
        data = {"homeserver": "https://evil.example.net", "room_id": "!r:example.com"}
        self.assertContains(self.post("edit", made.pk, **data), "Enter the access token again")
        made.refresh_from_db()
        self.assertEqual(made.homeserver, "https://matrix.example.com")
        self.post("edit", made.pk, secret="NEW", **data)
        made.refresh_from_db()
        self.assertEqual(made.secret, "NEW")

    def test_what_the_form_refuses(self):
        matrix = {"homeserver": "https://m.example.com", "room_id": "!r:m", "secret": "x"}
        for kind, data in (
            ("email", {}), ("email", {"recipients": "nobody"}),
            ("email", {"recipients": "a@example.com", "events": []}),
            ("teams", {"secret": "http://example.com/x"}), ("teams", {}),
            ("matrix", {**matrix, "homeserver": "http://m.example.com"}),
            ("matrix", {**matrix, "room_id": "#room:m"}), ("matrix", {**matrix, "secret": ""}),
            ("matrix", {**matrix, "secret": "tok\u201cen"}),
            ("webhook", {"secret": "https://[abc"}), ("webhook", {"secret": "https://a..b/x"}),
            ("webhook", {"secret": f"https://{'a' * 70}.example.com/"}),
            ("webhook", {"secret": "https://example.com:99999/"}),
            ("webhook", {}), ("webhook", {"secret": "ftp://example.com/x"}),
            ("webhook", {"secret": HOOK, "signing_key": "short"}),
            ("webhook", {"secret": HOOK, "signing_key": "whsec_not base64 at all!"}),
        ):
            with self.subTest(kind=kind, **data):
                self.assertEqual(self.post("create", kind, **data).status_code, 200)
        self.assertFalse(Channel.objects.exists())
        self.assertEqual(self.post("create", "sms").status_code, 404)
        # Inside a network, a receiver without TLS is common.
        self.assertEqual(self.post("create", "webhook", secret="http://n8n:5678/hook")
                         .status_code, 302)

    @override_settings(EMAIL_HOST="mail.example.com", DEFAULT_FROM_EMAIL="dns@example.com")
    def test_the_test_message(self):
        self.post("create", "email", include_people="on")
        self.post("test", Channel.objects.get().pk)
        self.assertEqual(mail.outbox[0].to, ["admin@example.com"])

    def test_the_test_message_shows_the_error(self):
        refused = answer(403, {"errcode": "M_FORBIDDEN"})
        with mock.patch("requests.Session.request", return_value=refused):
            response = self.client.post(reverse("notifications:test", args=[channel().pk]),
                                        follow=True)
        self.assertContains(response, "M_FORBIDDEN")

    def test_test_messages_end_before_the_web_server_ends_the_request(self):
        sent = []
        clock = mock.patch.object(service.time, "monotonic", side_effect=lambda: 25 * len(sent))
        made = channel("email", recipients="a@example.com\nb@example.com\nc@example.com")
        with clock, mock.patch("apps.notifications.senders.send",
                               side_effect=lambda *a, recipient, **k: sent.append(recipient)), \
                self.assertRaisesMessage(senders.SendError, "only 2 of 3"):
            service.send_test(self.admin, made)
        self.assertEqual(len(sent), 2)
        # gunicorn --timeout in the Dockerfile
        self.assertLess(service.TEST_TIME + senders.MAIL_DEADLINE, 120)

    def test_deleting(self):
        made = channel()
        self.post("delete", made.pk)
        self.assertFalse(Channel.objects.exists())

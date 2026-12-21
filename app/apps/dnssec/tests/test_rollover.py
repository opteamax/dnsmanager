"""Rollovers and key guards: no step may leave a zone that does not validate.

The stub assigns key types the way PowerDNS does — from the active keys of each
algorithm, so they change as keys do — and has its rules for key updates.
"""

from datetime import timedelta
from unittest import mock

from django.test import TestCase
from django.utils import timezone

from apps.accounts.models import User
from apps.core.exceptions import Conflict, NotFound, ValidationFailed
from apps.dnssec import service
from apps.dnssec.models import DelegationState, KeyRollover
from apps.zones.models import Zone

Stage = KeyRollover.Stage


class FakePowerDNS:
    def __init__(self):
        self.keys = {}
        self.next_id = 1

    def get_zone(self, zone, with_records=True):
        return {"name": zone, "rrsets": [], "dnssec": bool(self.keys)}

    def list_cryptokeys(self, zone):
        result = []
        for key in self.keys.values():
            active = [k for k in self.keys.values()
                      if k["active"] and k["algorithm"] == key["algorithm"]]
            split = len({k["flags"] for k in active}) == 2
            keytype = ("ksk" if key["flags"] == 257 else "zsk") if split else "csk"
            ds = [] if keytype == "zsk" else [f"{key['id']} 13 2 aa{key['id']}",
                                              f"{key['id']} 13 4 bb{key['id']}"]
            result.append({**key, "keytype": keytype, "ds": ds})
        return result

    def get_cryptokey(self, zone, key_id):
        for key in self.list_cryptokeys(zone):
            if key["id"] == key_id:
                return key
        raise NotFound("PowerDNS: object does not exist")

    def create_cryptokey(self, zone, *, keytype="csk", algorithm="ECDSAP256SHA256", bits=None,
                         active=True, published=True):
        if algorithm.startswith("RSA") and not bits:
            raise ValidationFailed("key requires the size (in bits) to be passed")
        key = {"id": self.next_id, "flags": 256 if keytype == "zsk" else 257, "bits": bits or 256,
               "algorithm": algorithm, "active": active, "published": published}
        self.keys[self.next_id] = key
        self.next_id += 1
        return self.get_cryptokey(zone, key["id"])

    def update_cryptokey(self, zone, key_id, *, active=None, published=None):
        self.get_cryptokey(zone, key_id)
        if active is None:
            raise ValidationFailed("Key 'active' not present or not a Bool")
        self.keys[key_id].update(active=active, published=published is not False)

    def delete_cryptokey(self, zone, key_id):
        self.get_cryptokey(zone, key_id)
        del self.keys[key_id]

    def update_zone(self, zone, **fields):
        pass

    def rectify(self, zone):
        pass


class Base(TestCase):
    def setUp(self):
        self.user = User.objects.create(username="admin", is_dns_admin=True)
        self.zone = Zone.objects.create(name="example.com.")
        self.pdns = FakePowerDNS()
        patcher = mock.patch("apps.dnssec.service.get_client", return_value=self.pdns)
        patcher.start()
        self.addCleanup(patcher.stop)

    def sign(self, key_style="csk", algorithm="ECDSAP256SHA256"):
        service.enable_dnssec(self.user, self.zone, key_style=key_style, algorithm=algorithm)
        # The parent publishes one digest type, as registries usually do.
        ds = [d for d in self.status()["ds_records"] if d.split()[2] == "2"]
        service.record_ds_confirmation(self.user, self.zone, ds_records=ds)

    def status(self):
        self.zone = Zone.objects.get(pk=self.zone.pk)
        return service.zone_status(self.zone)

    def start(self, kind, algorithm=None):
        return service.start_rollover(self.user, self.zone, kind=kind, algorithm=algorithm)

    def advance(self, rollover, *actions):
        for action in actions:
            rollover = service.advance_rollover(self.user, rollover, action, force=True)
        return rollover

    def keys(self):
        """``{id: "AP"}`` — which keys sign (A) and which are published (P)."""
        return {k["id"]: ("A" if k["active"] else "-") + ("P" if k["published"] else "-")
                for k in self.pdns.keys.values()}


class RolloverSequenceTests(Base):
    def test_a_combined_key_signs_next_to_the_old_one_until_the_ds_has_changed(self):
        self.sign()
        rollover = self.start("ksk")
        self.assertEqual(rollover.kind, "csk")
        self.assertEqual(self.keys(), {1: "AP", 2: "AP"})
        rollover = self.advance(rollover, "ds_submitted", "ds_confirmed")
        self.assertEqual(self.keys(), {1: "AP", 2: "AP"})
        rollover = self.advance(rollover, "retire")
        self.assertEqual(self.keys(), {1: "--", 2: "AP"})
        rollover = self.advance(rollover, "complete")
        self.assertEqual(self.keys(), {2: "AP"})
        self.assertEqual(rollover.stage, Stage.COMPLETED)
        self.assertEqual(self.pdns.keys[2]["flags"], 257)

    def test_a_ksk_roll_leaves_the_zsk_alone(self):
        self.sign("split")
        self.advance(self.start("ksk"), "ds_submitted", "ds_confirmed", "retire", "complete")
        self.assertEqual(self.keys(), {2: "AP", 3: "AP"})

    def test_a_zsk_roll_never_mentions_the_registrar(self):
        self.sign("split")
        rollover = self.start("zsk")
        self.assertEqual(self.keys(), {1: "AP", 2: "AP", 3: "-P"})
        self.assertEqual(service.rollover_next_step(rollover)["action"], "activate")
        rollover = self.advance(rollover, "activate")
        self.assertEqual(self.keys(), {1: "AP", 2: "-P", 3: "AP"})
        self.advance(rollover, "retire", "complete")
        self.assertEqual(self.keys(), {1: "AP", 3: "AP"})

    def test_a_zsk_roll_of_a_combined_key_is_refused(self):
        self.sign()
        with self.assertRaises(ValidationFailed):
            self.start("zsk")
        self.assertEqual(self.keys(), {1: "AP"})

    def test_an_algorithm_roll_replaces_both_keys_signatures_first(self):
        self.sign("split")
        rollover = self.start("algorithm", "ED25519")
        # RFC 6781, 4.1.4: signatures appear before the keys and go after them.
        self.assertEqual(self.keys(), {1: "AP", 2: "AP", 3: "A-", 4: "A-"})
        self.assertEqual([self.pdns.keys[i]["flags"] for i in (3, 4)], [257, 256])
        rollover = self.advance(rollover, "publish", "ds_submitted", "ds_confirmed")
        self.assertEqual(self.keys(), {1: "AP", 2: "AP", 3: "AP", 4: "AP"})
        rollover = self.advance(rollover, "retire")
        self.assertEqual(self.keys(), {1: "A-", 2: "A-", 3: "AP", 4: "AP"})
        self.assertFalse(service.rollover_next_step(rollover)["ready"])
        self.advance(rollover, "complete")
        self.assertEqual(self.keys(), {3: "AP", 4: "AP"})

    def test_an_algorithm_roll_needs_a_different_algorithm(self):
        self.sign()
        for algorithm in (None, "ECDSAP256SHA256", "RSASHA1"):
            with self.assertRaises(ValidationFailed):
                self.start("algorithm", algorithm)
        with self.assertRaises(ValidationFailed):
            self.start("csk", "ED25519")
        with self.assertRaises(ValidationFailed):
            self.start("nonsense")

    def test_rsa_keys_get_a_size(self):
        self.sign("split", "RSASHA256")
        self.start("zsk")
        self.assertEqual(self.pdns.keys[3]["bits"], 2048)

    def test_the_new_ds_is_recorded_when_its_visibility_is_confirmed(self):
        self.sign()
        rollover = self.advance(self.start("csk"), "ds_submitted", "ds_confirmed")
        state = DelegationState.objects.get(zone=self.zone)
        self.assertEqual(state.ds_published, ["2 13 2 aa2"])
        self.advance(rollover, "retire", "complete")
        self.assertFalse(self.status()["ds_mismatch"])

    def test_a_key_that_does_not_sign_is_repaired_before_going_on(self):
        self.sign()
        rollover = self.start("csk")
        self.pdns.keys[2]["active"] = False
        rollover = self.advance(rollover, "ds_submitted")
        self.assertEqual(rollover.stage, Stage.NEW_KEY_PUBLISHED)
        self.assertEqual(self.keys()[2], "AP")
        self.assertEqual(self.advance(rollover, "ds_submitted").stage, Stage.DS_SUBMITTED)


class CancelTests(Base):
    def test_cancelling_is_refused_once_the_parent_may_have_the_new_ds(self):
        self.sign()
        rollover = self.start("csk")
        for action in ("ds_submitted", "ds_confirmed", "retire"):
            rollover = self.advance(rollover, action)
            self.assertFalse(self.status()["rollover_can_cancel"])
            with self.assertRaises(Conflict):
                service.cancel_rollover(self.user, rollover)
            self.assertEqual(self.keys()[2], "AP")

    def test_a_zsk_that_signs_cannot_be_cancelled(self):
        self.sign("split")
        rollover = self.advance(self.start("zsk"), "activate")
        with self.assertRaises(Conflict):
            service.cancel_rollover(self.user, rollover)

    def test_a_refused_ds_leads_back_to_cancelling_after_a_wait(self):
        self.sign()
        rollover = self.advance(self.start("csk"), "ds_submitted")
        self.assertEqual(self.status()["rollover_back_step"]["action"], "ds_withdrawn")
        rollover = self.advance(rollover, "ds_withdrawn")
        with self.assertRaises(Conflict):
            service.cancel_rollover(self.user, rollover)
        KeyRollover.objects.update(cancel_after=timezone.now() - timedelta(seconds=1))
        service.cancel_rollover(self.user, rollover)
        self.assertEqual(self.keys(), {1: "AP"})

    def test_published_keys_of_a_new_algorithm_are_unpublished_before_they_go(self):
        self.sign()
        rollover = self.advance(self.start("algorithm", "ED25519"), "publish")
        with self.assertRaises(Conflict):
            service.cancel_rollover(self.user, rollover)
        self.advance(rollover, "unpublish")
        self.assertEqual(self.keys(), {1: "AP", 2: "A-"})

    def test_a_rollover_whose_new_key_is_gone_can_be_closed(self):
        self.sign()
        rollover = self.advance(self.start("csk"), "ds_submitted")
        del self.pdns.keys[2]
        with self.assertRaises(Conflict):
            self.advance(rollover, "ds_confirmed")
        self.assertTrue(self.status()["rollover_can_cancel"])
        self.assertEqual(service.cancel_rollover(self.user, rollover).stage, Stage.CANCELLED)

    def test_an_old_key_that_is_gone_counts_as_withdrawn(self):
        self.sign()
        rollover = self.advance(self.start("csk"), "ds_submitted", "ds_confirmed")
        del self.pdns.keys[1]
        rollover = self.advance(rollover, "retire", "complete")
        self.assertEqual(rollover.stage, Stage.COMPLETED)

    def test_unsigning_closes_the_rollover(self):
        self.sign()
        rollover = self.start("csk")
        service.record_ds_confirmation(self.user, self.zone, ds_records=[])
        DelegationState.objects.update(ds_withdrawn_at=timezone.now() - timedelta(hours=49))
        service.disable_dnssec(self.user, self.zone)
        rollover.refresh_from_db()
        self.assertEqual(rollover.stage, Stage.CANCELLED)

    def test_unsigning_is_refused_while_a_ds_is_on_its_way_to_the_parent(self):
        service.enable_dnssec(self.user, self.zone)
        self.advance(self.start("csk"), "ds_submitted")
        with self.assertRaises(Conflict):
            service.disable_dnssec(self.user, self.zone)


class KeyGuardTests(Base):
    def _refused(self, key_id, **state):
        before = self.keys()
        with self.assertRaises(Conflict):
            if state:
                service.set_key_state(self.user, self.zone, key_id, **state)
            else:
                service.delete_key(self.user, self.zone, key_id)
        self.assertEqual(self.keys(), before)

    def test_the_only_combined_key_stays(self):
        self.sign()
        self._refused(1)
        self._refused(1, active=False)
        self._refused(1, published=False)

    def test_an_active_zsk_does_not_replace_the_ksk(self):
        self.sign("split")
        self._refused(1)
        self._refused(1, active=False)
        self._refused(1, published=False)

    def test_a_key_the_parent_does_not_know_is_no_replacement(self):
        self.sign()
        service.add_key(self.user, self.zone, keytype="csk", active=True)
        self._refused(1)

    def test_a_signing_zsk_is_stopped_before_it_is_deleted(self):
        self.sign("split")
        self._refused(2)
        service.set_key_state(self.user, self.zone, 2, active=False)
        service.delete_key(self.user, self.zone, 2)
        self.assertEqual(self.keys(), {1: "AP"})

    def test_keys_of_an_open_rollover_are_left_to_it(self):
        self.sign("split")
        self.start("zsk")
        for key_id in (2, 3):
            self._refused(key_id)
            self._refused(key_id, active=True)

    def test_stopping_a_withdrawn_key_does_not_publish_it_again(self):
        self.sign()
        service.add_key(self.user, self.zone, keytype="csk", active=True, published=False)
        service.set_key_state(self.user, self.zone, 2, active=False)
        self.assertEqual(self.keys()[2], "--")


class DelegationRecordTests(Base):
    def test_a_ds_is_compared_regardless_of_its_spelling(self):
        self.sign()
        service.record_ds_confirmation(self.user, self.zone, ds_records=["1 13 2 A A1"])
        self.assertFalse(self.status()["ds_mismatch"])

    def test_a_recorded_ds_without_a_key_is_still_offered(self):
        self.sign()
        service.record_ds_confirmation(self.user, self.zone, ds_records=["9 13 2 cc"])
        status = self.status()
        self.assertTrue(status["ds_mismatch"])
        self.assertIn("9 13 2 cc", status["ds_choices"])
        self.assertNotIn("9 13 2 cc", status["ds_records"])


class InterruptedRolloverTests(Base):
    NEW = "ECDSAP384SHA384"

    def test_the_new_keys_stay_published_while_their_ds_may_be_cached(self):
        self.sign()
        rollover = self.advance(self.start("algorithm", self.NEW),
                                "publish", "ds_submitted", "ds_withdrawn")
        with self.assertRaises(ValidationFailed):
            self.advance(rollover, "unpublish")
        with self.assertRaises(Conflict):
            service.cancel_rollover(self.user, rollover)
        DelegationState.objects.all().delete()
        with self.assertRaises(Conflict):
            service.disable_dnssec(self.user, self.zone)
        self.assertEqual(self.keys(), {1: "AP", 2: "AP"})

        KeyRollover.objects.update(cancel_after=timezone.now() - timedelta(minutes=1))
        rollover.refresh_from_db()
        self.advance(rollover, "unpublish")
        self.assertEqual(self.keys(), {1: "AP", 2: "A-"})

    def test_a_start_that_fails_at_the_end_leaves_no_keys(self):
        self.sign("split")
        with (mock.patch.object(self.pdns, "rectify", side_effect=OSError("timeout")),
              self.assertRaises(OSError)):
            self.start("ksk")
        self.assertEqual(self.keys(), {1: "AP", 2: "AP"})

    def test_a_confirmation_that_was_never_recorded_is_named(self):
        self.sign()
        rollover = self.start("csk")
        # As left behind by versions that did not record the new DS.
        KeyRollover.objects.update(stage=Stage.DS_CONFIRMED)
        rollover.refresh_from_db()
        with self.assertRaisesMessage(Conflict, "Record delegation state"):
            self.advance(rollover, "retire")
        service.record_ds_confirmation(self.user, self.zone, ds_records=["2 13 2 aa2"])
        self.advance(rollover, "retire")
        self.assertEqual(self.keys(), {1: "--", 2: "AP"})

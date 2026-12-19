import pytest

from actmark.core import build_entity, build_signature, generate_keypair, ref_of


class Party:
    """A test participant: an entity plus its private key."""

    def __init__(self, name, entity_type="organization", created_at=None):
        self.name = name
        self.private_key, self.public_key = generate_keypair()
        self.entity = build_entity(self.public_key, entity_type=entity_type, created_at=created_at)
        self.ref = ref_of(self.entity)

    def sign(self, target, **kw):
        return build_signature(target, self.ref, self.private_key, **kw)

    def registration(self):
        return [{"kind": "object", "data": self.entity}, {"kind": "proof", "data": self.sign(self.entity)}]

    def profile(self, name=None, public=True):
        """Entries that publish a profile for this entity; returns (profile_ref, entries)."""
        from actmark.core import build_profile, build_record

        profile = build_profile(self.ref, name or self.name, nonce=True)
        entries = self.signed("object", profile)
        if public:
            entries += self.signed("record", build_record("disclosed", "profile", ref_of(profile), self.ref,
                                                          payload={"audience": "public"}, nonce=True))
        return ref_of(profile), entries

    def signed(self, kind, data, **kw):
        return [{"kind": kind, "data": data}, {"kind": "proof", "data": self.sign(data, **kw)}]


@pytest.fixture
def party():
    return Party

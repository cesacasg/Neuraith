from core.common.privacy import redact_if_strict, stable_hash


def test_stable_hash_devuelve_valor_estable():
    # El mismo valor con el mismo salt debe producir el mismo hash.
    first_hash = stable_hash("device-123", salt="aureon-test-salt")
    second_hash = stable_hash("device-123", salt="aureon-test-salt")

    assert first_hash == second_hash
    assert first_hash != "device-123"
    assert len(first_hash) == 64


def test_redact_if_strict_no_expone_valor(monkeypatch):
    # En modo strict se conserva solo una representación hasheada, no el valor original.
    monkeypatch.setenv("AUREON_PRIVACY_MODE", "strict")
    monkeypatch.setenv("AUREON_SALT", "aureon-test-salt")

    redacted = redact_if_strict("hostname-real", label="hostname")

    assert redacted["redacted"] is True
    assert redacted["label"] == "hostname"
    assert redacted["hash"] == stable_hash("hostname-real", salt="aureon-test-salt")
    assert "hostname-real" not in str(redacted)

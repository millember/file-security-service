from file_security.infrastructure.api_key_hasher import ApiKeyHasher


def test_hash_can_verify_original_secret() -> None:
    hasher = ApiKeyHasher()

    secret_hash = hasher.hash("secret-value")

    assert hasher.verify(secret_hash, "secret-value") is True
    assert hasher.verify(secret_hash, "wrong-value") is False


def test_hash_does_not_contain_plain_secret() -> None:
    hasher = ApiKeyHasher()

    secret_hash = hasher.hash("secret-value")

    assert "secret-value" not in secret_hash


def test_corrupt_hash_fails_closed() -> None:
    assert ApiKeyHasher().verify("broken hash", "secret") is False

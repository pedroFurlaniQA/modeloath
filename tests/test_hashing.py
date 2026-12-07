"""SHA-256 and Merkle tree correctness."""

import hashlib

import pytest

from modelseal.hashing import sha256_bytes, sha256_file
from modelseal.merkle import leaf_hash, merkle_root

# Official examples from NIST FIPS 180-2 (Appendix B) for SHA-256.
NIST_VECTORS = [
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    ),
    (b"a" * 1_000_000, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"),
]


@pytest.mark.parametrize("message,expected", NIST_VECTORS, ids=["empty", "abc", "448-bit", "million-a"])
def test_nist_vectors_bytes(message, expected):
    assert sha256_bytes(message) == expected


@pytest.mark.parametrize("chunk_size", [1, 7, 64, 1024 * 1024])
@pytest.mark.parametrize("message,expected", NIST_VECTORS, ids=["empty", "abc", "448-bit", "million-a"])
def test_nist_vectors_streaming(tmp_path, message, expected, chunk_size):
    # Odd chunk sizes force reads that cross SHA-256's 64-byte block boundaries.
    if chunk_size == 1 and len(message) > 1000:
        pytest.skip("too slow byte by byte")
    path = tmp_path / "msg.bin"
    path.write_bytes(message)
    assert sha256_file(path, chunk_size=chunk_size) == expected


def test_invalid_chunk_size(tmp_path):
    path = tmp_path / "x"
    path.write_bytes(b"x")
    with pytest.raises(ValueError):
        sha256_file(path, chunk_size=0)


def _leaves(n):
    return [leaf_hash(f"f{i}", hashlib.sha256(bytes([i])).hexdigest()) for i in range(n)]


def test_merkle_known_shapes():
    one, two, three = _leaves(1), _leaves(2), _leaves(3)
    node = lambda a, b: hashlib.sha256(b"\x01" + a + b).digest()  # noqa: E731
    assert merkle_root(one) == one[0].hex()
    assert merkle_root(two) == node(two[0], two[1]).hex()
    # RFC 6962: three leaves split as (2, 1).
    assert merkle_root(three) == node(node(three[0], three[1]), three[2]).hex()


def test_merkle_empty_is_defined():
    assert merkle_root([]) == hashlib.sha256(b"").hexdigest()


def test_leaf_and_node_are_domain_separated():
    # A two-leaf root must not equal a single leaf built from the same bytes.
    leaves = _leaves(2)
    forged_leaf = hashlib.sha256(b"\x00" + leaves[0] + leaves[1]).digest()
    assert merkle_root(leaves) != forged_leaf.hex()


def test_path_is_bound_into_leaf():
    digest = hashlib.sha256(b"same content").hexdigest()
    assert leaf_hash("a.bin", digest) != leaf_hash("b.bin", digest)

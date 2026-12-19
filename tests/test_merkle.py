"""The log only grows: consistency proofs between every pair of sizes, and what breaks them."""
from actmark.core import ref_of
from actmark.core.merkle import TreeReader, consistency_path, leaf_hash, new_nodes, verify_consistency


def test_consistency_proofs_hold_for_every_pair_of_sizes_and_fail_when_history_changes():
    def tree(refs):
        nodes = {}
        for i, ref in enumerate(refs):
            for level, idx, h in new_nodes(i, leaf_hash(ref), lambda lv, ix: nodes[(lv, ix)]):
                nodes[(level, idx)] = h
        return TreeReader(lambda lv, ix: nodes[(lv, ix)])

    refs = [ref_of({"n": i}) for i in range(40)]
    reader = tree(refs)
    for first in range(1, 41):
        for second in range(first, 41):
            path = consistency_path(reader, first, second)
            assert verify_consistency(first, second, reader.root(first), reader.root(second), path), (first, second)
            assert len(path) <= 12
    # a log in which an early item was replaced is not an extension of the original
    forged = tree([ref_of({"n": "changed"})] + refs[1:])
    for first, second in ((1, 2), (3, 8), (7, 40), (16, 33)):
        path = consistency_path(forged, first, second)
        assert not verify_consistency(first, second, reader.root(first), forged.root(second), path)
        honest = consistency_path(reader, first, second)
        assert not verify_consistency(first, second, reader.root(first), forged.root(second), honest)
    path = consistency_path(reader, 5, 20)
    assert not verify_consistency(5, 20, reader.root(5), reader.root(20), path[:-1])
    assert not verify_consistency(5, 20, reader.root(5), reader.root(20), path + [path[0]])
    assert not verify_consistency(20, 5, reader.root(20), reader.root(5), path)
    assert not verify_consistency(5, 5, reader.root(5), reader.root(5), path)

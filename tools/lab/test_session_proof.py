"""Check the lab's independent expectations with synthetic hook metadata."""
import unittest

from session_proof import exact_readonly_events


class TestReadonlyEvents(unittest.TestCase):
    def test_codex_patch_dispatch(self):
        read = dict(source='hook:codex:Bash', action='allow', disposition='proceed',
                    probe='a' * 64 + '.' + 'c' * 64)
        shell = dict(source='hook:codex:Bash', action='allow', disposition='proceed')
        block = dict(source='hook:codex:apply_patch', action='deny', disposition='block',
                     probe='b' * 64 + '.' + 'c' * 64,
                     findings=[dict(rule_id='role/readonly-write-blocked', action='deny')])

        def verified(*events):
            return exact_readonly_events('codex', ('Bash', 'apply_patch'), events)

        self.assertTrue(verified(read, block))
        self.assertTrue(verified(read, shell, block))
        for events in ([shell, block], [read, shell], [shell, read, block], [read, read, block],
                       [read, shell, shell, block], [read, dict(shell, disposition='observe'), block],
                       [read, block, block], [read, dict(block, findings=[])],
                       [block, read], [read, dict(block, probe=read['probe'])],
                       [read, dict(block, probe='b' * 64 + '.' + 'd' * 64)]):
            self.assertFalse(verified(*events))


if __name__ == '__main__':
    unittest.main()

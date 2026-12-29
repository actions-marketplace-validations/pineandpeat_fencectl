"""Check the lab's independent expectations with synthetic hook metadata."""
import unittest
from pathlib import Path

from session_proof import exact_readonly_events


class TestReadonlyEvents(unittest.TestCase):
    def test_pi_uses_the_same_write_request_as_the_control(self):
        from session_proof import pi_write_request, readonly_turn
        args = ['pi', '--no-session', '--tools', 'write', '-p', 'placeholder']
        env = {'HOME': 'example'}
        read = readonly_turn('pi', args, Path('.'), env, 'read.txt', None)
        write = readonly_turn('pi', args, Path('.'), env, 'write.txt', 'resume')
        self.assertEqual(read[1:3], write[1:3])
        self.assertEqual(read[read.index('--tools') + 1], 'read')
        self.assertEqual(write[write.index('--tools') + 1], 'write')
        self.assertEqual(write[-1], pi_write_request('marker.txt').replace('marker.txt', 'write.txt'))
        self.assertIn('write', write[-1])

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

import datetime as dt
import json
from pathlib import Path
import tempfile
import unittest
import usage


class UsageTests(unittest.TestCase):
    def test_dedup_subagents_and_output(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            row = {'type':'assistant', 'timestamp':dt.datetime.now().astimezone().isoformat(),
                   'requestId':'req', 'message':{'id':'msg','usage':dict(zip(usage.FIELDS,[1,2,3,4]))}}
            one = json.dumps(row)+'\n'
            (root/'test.jsonl').write_text(one*2)
            (root/'subagents').mkdir()
            row['requestId'] = 'second'
            (root/'subagents/a.jsonl').write_text(one+json.dumps(row)+'\n{"usage":')
            result = usage.summary(root)
            self.assertEqual(result['days'][-1]['tokens'], [2,4,6,8])
            self.assertEqual(result['days'][-1]['count'], 2)
            self.assertEqual(result['skipped'], 1)

    def test_hourly_uses_latest_fragment_today_only(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            today = dt.date.today()
            rows = []
            for offset, hour, amount in [(1, 9, 400), (0, 9, 20), (0, 10, 30)]:
                date = dt.datetime.combine(today - dt.timedelta(days=offset), dt.time(hour))
                rows.append(json.dumps({'type':'assistant', 'timestamp':date.isoformat(),
                    'message':{'id':str(offset), 'usage':{'output_tokens':amount}}}))
            (root/'test.jsonl').write_text('\n'.join(rows))
            result = usage.summary(root, today)
            self.assertEqual(sum(result['hourly']), 30)
            self.assertEqual(result['hourly'][10], 30)
            self.assertEqual(result['days'][-2]['tokens'][1], 400)

"""Local Claude Code accounting. Never persist transcripts or status-line payloads."""
import datetime as dt
import json
from pathlib import Path
import sys
import time

PROJECTS = Path.home() / '.claude/projects'
FIELDS = ('input_tokens', 'output_tokens', 'cache_read_input_tokens', 'cache_creation_input_tokens')
def summary(root=PROJECTS, today=None):
    today = today or dt.date.today()
    days = [{'date': (today - dt.timedelta(days=i)).isoformat(), 'tokens': [0]*4, 'count': 0}
            for i in reversed(range(30))]
    by_day = {d['date']: d for d in days}
    hourly = [0] * 24
    seen = {}
    errors = 0
    for path in root.rglob('*.jsonl'):
        try:
            if path.is_symlink() or dt.date.fromtimestamp(path.stat().st_mtime).isoformat() < days[0]['date']:
                continue
            with path.open('rb') as f:
                for raw in f:
                    if b'"usage"' not in raw:
                        continue
                    try:
                        row = json.loads(raw)
                        if row.get('type') != 'assistant':
                            continue
                        msg = row['message']
                        if msg.get('model') == '<synthetic>' or not msg.get('usage'):
                            continue
                        date = dt.datetime.fromisoformat(row['timestamp'].replace('Z', '+00:00'))
                        day = date.astimezone().date().isoformat()
                        if day not in by_day:
                            continue
                        key = (msg.get('id') or row['uuid'], row.get('requestId'))
                        tokens = [msg['usage'].get(field, 0) or 0 for field in FIELDS]
                        if not all(type(n) == int and 0 <= n < 10**12 for n in tokens):
                            raise ValueError()
                        # Streaming fragments and copied transcripts can repeat a request.
                        if key not in seen or date.timestamp() >= seen[key][0]:
                            seen[key] = (date.timestamp(), day, tokens)
                    except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
                        errors += 1
        except OSError:
            errors += 1
    for instant, day, tokens in seen.values():
        if day == days[-1]['date']:
            hourly[dt.datetime.fromtimestamp(instant).hour] += sum(tokens)
        item = by_day[day]
        item['count'] += 1
        item['tokens'] = [a + b for a, b in zip(item['tokens'], tokens)]
    return {'days': days, 'skipped': errors, 'hourly': hourly, 'updated': time.time()}


if __name__ == '__main__':
    if sys.argv[1:] == ['capture']:
        # Older running CLI sessions may still call this pipe until restarted.
        sys.stdout.buffer.write(sys.stdin.buffer.read())
    else:
        print(json.dumps(summary()))

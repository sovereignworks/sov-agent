import http.client
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from sov_agent_lite import vendor_adapters
from sov_agent_lite.adapters import run_subprocess_adapter
from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.server import create_server
from sov_agent_lite.vendor_adapters import execute_vendor_lane

def _text(value):
    return value if isinstance(value, str) else json.dumps(value)

def _run_of(data):
    if isinstance(data, dict) and isinstance(data.get('run'), dict):
        return data['run']
    if isinstance(data, dict) and isinstance(data.get('call'), dict):
        return data['call']
    return data

class ExternalOkCodeAnswerUnredactedTest(unittest.TestCase):
    def test_subprocess_and_vendor_lane_preserve_done_answer_and_redact_failure(self):
        fake_auth = 'Bear' + 'er ' + 'test-token-1234'
        fake_cidr = '.'.join(('10', '0', '0', '0')) + '/8'
        mask = '[' + 'REDACTED' + ']'
        payload = 'Authorization: ' + fake_auth + ' cidr: ' + fake_cidr
        code = 'import sys; print(' + repr(payload) + '); print(' + repr(payload) + ', file=sys.stderr)'
        result = run_subprocess_adapter([sys.executable, '-c', code], '', timeout_s=10.0)
        self.assertIn(fake_auth, _text(result['answer']))
        self.assertIn(fake_cidr, _text(result['answer']))
        self.assertNotIn(mask, _text(result['answer']))
        self.assertIn(mask, _text(result['stderr']))
        self.assertNotIn(fake_auth, _text(result['stderr']))
        self.assertNotIn(fake_cidr, _text(result["stderr"]))
        td = tempfile.TemporaryDirectory(); self.addCleanup(td.cleanup); tmp = Path(td.name)
        def write_script(name, out, err, rc):
            script = tmp / name
            script.write_text('#!/usr/bin/env python3\nimport sys\nsys.stdout.write(' + repr(out) + ')\nsys.stderr.write(' + repr(err) + ')\nsys.exit(' + str(rc) + ')\n')
            script.chmod(0o755)
            return script
        ok_script = write_script('ok_lane.py', payload + '\n', fake_auth + '\n', 0)
        lane = {'client': 'codex', 'model': 'gpt-test', 'service': 'openai', 'family': 'openai', 'review_tier': 'top', 'binary': str(ok_script), 'is_local': False}
        with mock.patch.object(vendor_adapters, '_sandbox_argv', lambda argv, *a, **kw: (argv, {})):
            ok_result = execute_vendor_lane(lane, 'prompt', timeout_s=15.0)
        self.assertIn(fake_auth, _text(ok_result['answer']))
        self.assertIn(fake_cidr, _text(ok_result['answer']))
        self.assertNotIn(mask, _text(ok_result['answer']))
        fail_script = write_script('fail_lane.py', '', payload + '\n', 1)
        lane['binary'] = str(fail_script)
        with mock.patch.object(vendor_adapters, '_sandbox_argv', lambda argv, *a, **kw: (argv, {})):
            fail_res = execute_vendor_lane(lane, 'prompt', timeout_s=15.0)
        self.assertFalse(fail_res['ok'])
        self.assertEqual('', fail_res['answer'])
        self.assertIn(mask, _text(fail_res['error']))
        self.assertNotIn(fake_auth, _text(fail_res['error']))
        self.assertNotIn(fake_cidr, _text(fail_res["error"]))

    def test_http_external_ok_author_answer_unredacted_attestation_and_isolation(self):
        fake_auth = 'Bear' + 'er ' + 'test-token-1234'
        fake_cidr = '.'.join(('10', '0', '0', '0')) + '/8'
        mask = '[' + 'REDACTED' + ']'
        file_content = 'H = {"Authorization": "' + fake_auth + '", "cidr": "' + fake_cidr + '"}'
        expected_file_content = file_content
        answer = json.dumps({'files': {'tests/test_gen.py': file_content}})
        def executor(*args, **kwargs):
            return {'ok': True, 'state': 'done', 'answer': answer}
        td = tempfile.TemporaryDirectory(); self.addCleanup(td.cleanup); tmp = Path(td.name)
        lane = LaneSpec(client='ext', service='ext', model='ext', family='ext', is_local=False, workers=1, review_tier='top', binary='', endpoint_url='')
        store = RouterStore(str(Path(tmp) / 'router.db'), [lane], executor=executor, budget_cap_micros=1000)
        self.addCleanup(store.close)
        server = create_server(store, {'tok-owner': 'owner', 'tok-other': 'other'}, host='127.0.0.1', port=0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        def cleanup_server():
            server.shutdown()
            server.server_close()
            thread.join(2)
        self.addCleanup(cleanup_server)
        def request(method, path, tok, body=None):
            conn = http.client.HTTPConnection(*server.server_address[:2], timeout=5)
            headers = {'Authorization': 'Bear' + 'er ' + tok, 'Content-Type': 'application/json'}
            conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            conn.close()
            return resp.status, json.loads(raw.decode('utf-8')) if raw else {}
        body = {'prompt': 'write code', 'select': {"client": "ext"}, 'wait_s': 5, 'input_tiers': ['external_ok'], 'target_repo': 'sovereignworks/sov-agent', 'target_branch': 'sovworks/85d0e8c8', 'story_id': '85d0e8c8'}
        status, post_data = request('POST', '/v1/calls', 'tok-owner', body)
        self.assertEqual(200, status)
        post_run = _run_of(post_data)
        self.assertEqual('done', post_run['state'])
        self.assertIn("answer", post_run)
        post_decoded = json.loads(post_run["answer"])
        self.assertEqual(expected_file_content, post_decoded["files"]["tests/test_gen.py"])
        self.assertIn(fake_auth, _text(post_run["answer"]))
        self.assertIn(fake_cidr, _text(post_run["answer"]))
        self.assertIn(fake_auth, json.dumps(post_data))
        self.assertIn(fake_cidr, json.dumps(post_data))
        self.assertNotIn(mask, json.dumps(post_data))
        run_id = post_run['id']
        status, get_data = request('GET', '/v1/calls/' + str(run_id), 'tok-owner')
        self.assertEqual(200, status)
        get_run = _run_of(get_data)
        self.assertEqual('done', get_run['state'])
        self.assertIn("answer", get_run)
        get_decoded = json.loads(get_run["answer"])
        self.assertEqual(expected_file_content, get_decoded["files"]["tests/test_gen.py"])
        self.assertIn(fake_auth, _text(get_run["answer"]))
        self.assertIn(fake_cidr, _text(get_run["answer"]))
        self.assertNotIn(mask, json.dumps(get_data))
        status, att = request('GET', '/v1/calls/' + str(run_id) + '/attestation', 'tok-owner')
        self.assertEqual(200, status)
        self.assertNotIn('answer', att)
        self.assertNotIn(fake_auth, json.dumps(att))
        self.assertNotIn(fake_cidr, json.dumps(att))
        status, _other = request('GET', '/v1/calls/' + str(run_id), 'tok-other')
        self.assertEqual(404, status)
        other_body = json.dumps(_other)
        self.assertNotIn(fake_auth, other_body)
        self.assertNotIn(fake_cidr, other_body)
        status, att_other = request('GET', '/v1/calls/' + str(run_id) + '/attestation', 'tok-other')
        self.assertEqual(200, status)
        self.assertNotIn("answer", att_other)
        self.assertNotIn(fake_auth, json.dumps(att_other))
        self.assertNotIn(fake_cidr, json.dumps(att_other))

    def test_router_privacy_tier_local_lane_and_failure_redaction_boundaries(self):
        fake_auth = 'Bear' + 'er ' + 'test-token-1234'
        fake_cidr = '.'.join(('10', '0', '0', '0')) + '/8'
        mask = '[' + 'REDACTED' + ']'
        payload = 'Authorization: ' + fake_auth + ' cidr: ' + fake_cidr
        def executor(*args, **kwargs):
            strs = [a for a in args if isinstance(a, str)]
            prompt = kwargs.get('prompt', strs[-1] if strs else '')
            if prompt == 'fail':
                return {'ok': False, 'state': 'failed', 'answer': payload, 'error': payload}
            return {'ok': True, 'state': 'done', 'answer': payload}
        td = tempfile.TemporaryDirectory(); self.addCleanup(td.cleanup); tmp = Path(td.name)
        ext = LaneSpec(client='ext', service='ext', model='ext', family='ext', is_local=False, workers=1, review_tier='top', binary='', endpoint_url='')
        loc = LaneSpec(client='loc', service='loc', model='loc', family='loc', is_local=True, workers=1, review_tier='standard', binary='', endpoint_url='http://127.0.0.1:11434')
        store = RouterStore(str(Path(tmp) / 'router.db'), [ext, loc], executor=executor, budget_cap_micros=1000)
        self.addCleanup(store.close)
        def submit(prompt, select, tiers):
            return store.submit_call('owner', prompt, select=select, input_tiers=tiers, wait_s=5.0, target_repo='sovereignworks/sov-agent', target_branch='sovworks/85d0e8c8', story_id='85d0e8c8')
        _s, run = submit('write code', {"client": "ext"}, ['external_ok'])
        self.assertIn(fake_auth, _text(run['answer']))
        self.assertIn(fake_cidr, _text(run['answer']))
        self.assertNotIn(mask, _text(run['answer']))
        fetched = store.get_run(run['id'], caller='owner')
        self.assertIn(fake_auth, _text(fetched['answer']))
        self.assertIn(fake_cidr, _text(fetched['answer']))
        self.assertNotIn(mask, _text(fetched['answer']))
        _s, run = submit('write code', {"client": "ext"}, ['external_redacted'])
        self.assertNotIn(fake_auth, _text(run['answer']))
        self.assertNotIn(fake_cidr, _text(run['answer']))
        self.assertIn(mask, _text(run['answer']))
        _s, run = submit('write code', {"client": "loc"}, ['external_ok'])
        self.assertNotIn(fake_auth, _text(run['answer']))
        self.assertNotIn(fake_cidr, _text(run['answer']))
        self.assertIn(mask, _text(run['answer']))
        _s, run = submit('write code', {"client": "loc"}, ['local_only'])
        self.assertNotIn(fake_auth, _text(run['answer']))
        self.assertNotIn(fake_cidr, _text(run['answer']))
        self.assertIn(mask, _text(run['answer']))
        _s, run = submit('fail', {"client": "ext"}, ['external_ok'])
        self.assertNotIn(fake_auth, _text(run.get('error', '')))
        self.assertNotIn(fake_cidr, _text(run.get('error', '')))
        self.assertNotIn(fake_auth, _text(run.get('answer', '')))
        self.assertNotIn(fake_cidr, _text(run.get('answer', '')))
        self.assertIn(mask, _text(run.get('error', '')))

if __name__ == '__main__':
    unittest.main()

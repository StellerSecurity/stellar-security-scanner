"""Offline graph and HTTP diagnostic regression tests; no packages executed."""
import sys
import io
from pathlib import Path
import unittest
from unittest.mock import patch
import urllib.error
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scanner'))
import package_guard as guard
import package_acquisition as acquisition

class ComposerBindings(unittest.TestCase):
    def gaps(self, provider, requirement='^12.0', root=None):
        gaps=[]
        guard.check_composer_graph('composer.lock', root or {}, {'packages': [provider, {'name':'test/consumer','require':{'illuminate/contracts':requirement}}]}, lambda *args: gaps.append(args))
        return gaps
    def test_self_version(self):
        self.assertEqual([],self.gaps({'name':'laravel/framework','version':'v12.62.0','replace':{'illuminate/contracts':'self.version'}}))
    def test_exact_provide(self):
        self.assertEqual([],self.gaps({'name':'test/provider','version':'1.0.0','provide':{'illuminate/contracts':'12.1.0'}}))
    def test_wrong_major_rejected(self):
        self.assertTrue(self.gaps({'name':'test/provider','version':'11.0.0','replace':{'illuminate/contracts':'self.version'}}))
    def test_wildcard_alias_rejected(self):
        self.assertTrue(self.gaps({'name':'test/provider','version':'12.0.0','replace':{'illuminate/contracts':'*'}}))
    def test_unlocked_root_alias_rejected(self):
        self.assertTrue(self.gaps({'name':'test/other'},root={'replace':{'illuminate/contracts':'12.0.0'}}))
    def test_or_and_caret_boundaries(self):
        for version,requirement,expected in [('12.1.0','^11.0|^12.0',True),('12.1.0','^12.2',False),('13.0.0','^12.0',False),('0.2.0','^0.1',False),('12.1.0-dev','^12.0',False),('12.1.0','>=12',False)]:
            self.assertEqual(expected,guard.composer_binding_matches(version,requirement))
    def test_major_only_caret_replacement_bindings(self):
        provider = {
            'name': 'laravel/framework',
            'replace': {
                'illuminate/filesystem': 'self.version',
                'illuminate/support': 'self.version',
            },
        }
        consumer = {
            'name': 'azure-oss/storage-blob-laravel',
            'require': {'illuminate/filesystem': '^10|^11', 'illuminate/support': '^10|^11'},
        }
        for version, expected_gaps in [('v10.48.23', 0), ('11.0.0', 0), ('9.99.0', 2),
                                       ('12.0.0', 2), ('10.0.0-dev', 2)]:
            with self.subTest(version=version):
                gaps = []
                lock = {'packages': [dict(provider, version=version), consumer]}
                guard.check_composer_graph('composer.lock', {}, lock, lambda *args: gaps.append(args))
                self.assertEqual(expected_gaps, len(gaps))
    def test_forged_alias_rejected_before_archive(self):
        import json
        ref='a'*40
        row={'name':'test/provider','version':'12.0.0','source':{'type':'git','url':'https://github.com/test/provider.git','reference':ref},'dist':{'type':'zip','url':'https://api.github.com/repos/test/provider/zipball/'+ref,'reference':ref,'shasum':''}}
        forged=dict(row, replace={'illuminate/contracts':'self.version'})
        plan=acquisition._composer_row(forged)
        plan['registry_context']='default-packagist'
        replies=[{'id':1,'private':False,'full_name':'test/provider','visibility':'public'}, {'package':{'name':'test/provider','repository':'https://github.com/test/provider','versions':{'12.0.0':row}}}]
        calls=[]
        def fetch(url, limit):
            calls.append(url)
            return json.dumps(replies.pop(0)).encode()
        with self.assertRaisesRegex(acquisition.AcquisitionError,'composer-virtual-binding-provenance-mismatch'):
            acquisition.acquire(plan,fetch=fetch)
        self.assertEqual(len(calls),2)

    def test_github_archive_redirect_media_types(self):
        ref='a'*40
        url='https://api.github.com/repos/test/provider/zipball/'+ref
        target='https://codeload.github.com/test/provider/legacy.zip/'+ref
        requests=[]
        class Response:
            status=200
            headers={}
            def geturl(self): return target
            def __enter__(self): return self
            def __exit__(self,*args): pass
            def read(self,*args):
                if len(requests)==2:
                    requests.append(None)
                    return b'archive'
                return b''
        def open_request(request,timeout):
            requests.append(request)
            if len(requests)==1:
                raise urllib.error.HTTPError(url,302,'redirect',{'Location':target},io.BytesIO())
            return Response()
        with patch.object(acquisition.urllib.request,'build_opener') as opener:
            opener.return_value.open.side_effect=open_request
            self.assertEqual(acquisition.public_fetch(url,1024),b'archive')
        self.assertEqual(requests[0].get_header('Accept'),'application/vnd.github+json')
        self.assertEqual(requests[1].get_header('Accept'),'application/octet-stream')

    def test_http_status_without_sensitive_data(self):
        for status in (403,404,429,500):
            error=urllib.error.HTTPError('https://example.invalid/secret',status,'secret',{},io.BytesIO(b'private response'))
            with patch.object(acquisition.urllib.request,'build_opener') as opener:
                opener.return_value.open.side_effect=error
                with self.assertRaisesRegex(acquisition.AcquisitionError,'^package-request-rejected-http-'+str(status)+'$'):
                    acquisition.public_fetch('https://api.github.com/repos/laravel/framework',1024)

if __name__=='__main__': unittest.main()

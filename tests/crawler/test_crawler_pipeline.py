from raveneye.crawler.classifier import classify
from raveneye.core.rate_limit import TokenBucket


def test_classifier():
    assert classify('https://x.test/app.js','application/javascript',200)=='static_asset'
    assert classify('https://x.test/api/users','application/json',200)=='api_endpoint'
    assert classify('https://x.test/nope','text/html',404)=='error'

from app import is_malicious

def test_malware_is_blocked():
    result = is_malicious("http://testsafebrowsing.appspot.com/s/malware.html")
    assert result == True

def test_phishing_is_blocked():
    result = is_malicious("http://testsafebrowsing.appspot.com/s/phishing.html")
    assert result == True

def test_safe_link_is_allowed():
    result = is_malicious("https://en.wikipedia.org")
    assert result == False
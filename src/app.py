import json
import string
import random
import os
import urllib.request
import boto3

dynamodb = boto3.resource('dynamodb')
table = dynamodb.Table(os.environ.get('TABLE_NAME', 'url-table'))

# 1. PASTE YOUR GOOGLE API KEY HERE
SAFE_BROWSING_API_KEY = "AIzaSyARhit3LyiJzs8WdZ-jqLIgJvFivIMMtOA"

def is_malicious(url):
    api_url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={SAFE_BROWSING_API_KEY}"
    payload = {
        "client": {"clientId": "url-shortener", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}]
        }
    }
    data = json.dumps(payload).encode('utf-8')
    req = urllib.request.Request(api_url, data=data, headers={'Content-Type': 'application/json'})
    
    try:
        with urllib.request.urlopen(req) as response:
            result = json.loads(response.read().decode())
            return "matches" in result
    except Exception as e:
        print(f"Security scan failed: {e}")
        return False

# 2. NEW: Restored Redirect Logic
def redirect_url(event, context):
    try:
        path_params = event.get('pathParameters') or {}
        alias = list(path_params.values())[0] if path_params else event.get('rawPath', '').strip('/')
        
        if not alias:
            return {"statusCode": 404, "body": "No alias provided"}
            
        response = table.get_item(Key={'short_code': alias})
        item = response.get('Item')
        
        if item and 'longUrl' in item:
            return {
                "statusCode": 301,
                "headers": {
                    "Location": item['longUrl'],
                    "Cache-Control": "no-cache"
                }
            }
        return {"statusCode": 404, "body": "Short URL not found in database"}
    except Exception as e:
        print(f"Redirect Error: {e}")
        return {"statusCode": 500, "body": "Internal Server Error"}

# 3. EXISTING: Shortener & Scanner Logic
def shorten_url(event, context):
    # Fallback check: if API Gateway routes GET requests here, send them to the redirect function
    http_method = event.get('httpMethod') or event.get('requestContext', {}).get('http', {}).get('method', '')
    if http_method.upper() == 'GET':
        return redirect_url(event, context)

    try:
        body = json.loads(event.get('body', '{}'))
        long_url = body.get('longUrl')
        
        if not long_url:
            return {"statusCode": 400, "body": json.dumps({"error": "Missing longUrl"})}

        if is_malicious(long_url):
            return {
                "statusCode": 400,
                "headers": {"Access-Control-Allow-Origin": "*"},
                "body": json.dumps({"error": "SECURITY_ALERT", "message": "Security Alert: This URL is flagged for malware or phishing."})
            }

        custom_alias = body.get('customAlias')
        alias = custom_alias if custom_alias else ''.join(random.choices(string.ascii_letters + string.digits, k=6))
        table.put_item(Item={'short_code': alias, 'longUrl': long_url})
        
        return {
            "statusCode": 200,
            "headers": {"Access-Control-Allow-Origin": "*"},
            "body": json.dumps({"shortUrl": f"https://ovipepopx0.execute-api.ap-south-1.amazonaws.com/{alias}"})
        }
    except Exception as e:
        print(f"Shorten Error: {e}")
        return {"statusCode": 500, "body": json.dumps({"error": str(e)})}
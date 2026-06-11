from flask import Flask, render_template, request
import pickle
import numpy as np
import re
import pandas as pd
from urllib.parse import urlparse
import warnings
warnings.filterwarnings('ignore')

app = Flask(__name__)

model = pickle.load(open('phishing_model.pkl', 'rb'))
feature_columns = pickle.load(open('feature_columns.pkl', 'rb'))

def extract_features(url):
    parsed = urlparse(url)
    hostname = parsed.netloc
    path = parsed.path
    words = re.findall(r'\w+', url)
    host_words = re.findall(r'\w+', hostname)
    path_words = re.findall(r'\w+', path)

    data = {col: 0 for col in feature_columns}

    data['length_url'] = len(url)
    data['length_hostname'] = len(hostname)
    data['ip'] = 1 if re.search(r'\d+\.\d+\.\d+\.\d+', hostname) else 0
    data['nb_dots'] = url.count('.')
    data['nb_hyphens'] = url.count('-')
    data['nb_at'] = url.count('@')
    data['nb_qm'] = url.count('?')
    data['nb_and'] = url.count('&')
    data['nb_or'] = url.count('|')
    data['nb_eq'] = url.count('=')
    data['nb_underscore'] = url.count('_')
    data['nb_tilde'] = url.count('~')
    data['nb_percent'] = url.count('%')
    data['nb_slash'] = url.count('/')
    data['nb_star'] = url.count('*')
    data['nb_colon'] = url.count(':')
    data['nb_comma'] = url.count(',')
    data['nb_semicolumn'] = url.count(';')
    data['nb_dollar'] = url.count('$')
    data['nb_space'] = url.count(' ')
    data['nb_www'] = 1 if 'www.' in url else 0
    data['nb_com'] = url.count('.com')
    data['nb_dslash'] = url.count('//')
    data['http_in_path'] = 1 if 'http' in path else 0
    data['https_token'] = 1 if parsed.scheme == 'https' else 0
    data['ratio_digits_url'] = sum(c.isdigit() for c in url) / len(url) if len(url) > 0 else 0
    data['ratio_digits_host'] = sum(c.isdigit() for c in hostname) / len(hostname) if len(hostname) > 0 else 0
    data['punycode'] = 1 if 'xn--' in url else 0
    data['port'] = 1 if parsed.port else 0
    data['tld_in_path'] = 1 if re.search(r'\.(com|net|org|info|biz)', path) else 0
    data['tld_in_subdomain'] = 1 if re.search(r'\.(com|net|org|info|biz)\.', hostname) else 0
    data['abnormal_subdomain'] = 1 if re.search(r'(^|\.)(ww\w|wwww|www\d)', hostname) else 0
    data['nb_subdomains'] = len(hostname.split('.')) - 2 if len(hostname.split('.')) > 2 else 0
    data['prefix_suffix'] = 1 if '-' in hostname else 0
    data['shortening_service'] = 1 if re.search(r'bit\.ly|goo\.gl|tinyurl|ow\.ly|t\.co', url) else 0
    data['path_extension'] = 1 if re.search(r'\.(php|html|asp|exe|js)', path) else 0
    data['nb_redirection'] = url.count('//')
    data['nb_external_redirection'] = 1 if url.count('http') > 1 else 0
    data['length_words_raw'] = len(words)
    data['char_repeat'] = sum(1 for i in range(len(url)-1) if url[i] == url[i+1])
    data['shortest_words_raw'] = min(len(w) for w in words) if words else 0
    data['shortest_word_host'] = min(len(w) for w in host_words) if host_words else 0
    data['shortest_word_path'] = min(len(w) for w in path_words) if path_words else 0
    data['longest_words_raw'] = max(len(w) for w in words) if words else 0
    data['longest_word_host'] = max(len(w) for w in host_words) if host_words else 0
    data['longest_word_path'] = max(len(w) for w in path_words) if path_words else 0
    data['avg_words_raw'] = sum(len(w) for w in words) / len(words) if words else 0
    data['avg_word_host'] = sum(len(w) for w in host_words) / len(host_words) if host_words else 0
    data['avg_word_path'] = sum(len(w) for w in path_words) / len(path_words) if path_words else 0

    phish_keywords = ['secure', 'account', 'update', 'login', 'signin', 'bank', 'verify', 'free', 'lucky', 'bonus', 'ebayisapi', 'webscr']
    data['phish_hints'] = sum(1 for k in phish_keywords if k in url.lower())

    brands = ['paypal', 'google', 'apple', 'microsoft', 'amazon', 'facebook', 'netflix']
    data['domain_in_brand'] = 1 if any(b in hostname.lower() for b in brands) else 0
    data['brand_in_subdomain'] = 1 if any(b in hostname.split('.')[0].lower() for b in brands) else 0
    data['brand_in_path'] = 1 if any(b in path.lower() for b in brands) else 0

    suspicious_tlds = ['.zip', '.review', '.country', '.kim', '.cricket', '.science', '.work', '.party', '.gq', '.link']
    data['suspecious_tld'] = 1 if any(t in url for t in suspicious_tlds) else 0

    return pd.DataFrame([data])

def rule_based_check(url):
    suspicious_keywords = ['secure', 'login', 'verify', 'update', 'account', 'banking', 'confirm', 'paypal', 'signin', 'free', 'lucky', 'bonus']
    suspicious_tlds = ['.xyz', '.tk', '.gq', '.ml', '.cf', '.ga', '.zip']
    parsed = urlparse(url)

    red_flags = sum([
        '-' in parsed.netloc,
        any(k in url.lower() for k in suspicious_keywords),
        any(t in url.lower() for t in suspicious_tlds),
        bool(re.search(r'\d+\.\d+\.\d+\.\d+', url)),
        not url.startswith('https'),
        parsed.netloc.count('.') > 2
    ])
    return red_flags

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/predict', methods=['POST'])
def predict():
    url = request.form['url']
    red_flags = rule_based_check(url)
    if red_flags >= 2:
        result = 'PHISHING'
    else:
        features = extract_features(url)
        prediction = model.predict(features)
        result = 'PHISHING' if prediction[0] == 1 else 'SAFE'
    return render_template('index.html', result=result)

if __name__ == '__main__':
    app.run(debug=False)
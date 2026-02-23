certbot-dns-plesk-auth-key
============

Plesk DNS Authenticator plugin for [Certbot](https://certbot.eff.org/) using API key authentication.

This plugin enables automatic DNS-01 challenge validation using Plesk's XML-RPC API with secure API key authentication.

Installation
------------

```
pip install certbot-dns-plesk-auth-key
```

Verify:

```
$ certbot plugins --text

- - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -
* dns-plesk
Description: Obtain certificates using a DNS TXT record by using the plesk dns api.
Interfaces: IAuthenticator, IPlugin
Entry point: dns-plesk = certbot_dns_plesk.dns_plesk:Authenticator

...
```

Configuration
-------------

### Requirements

This plugin requires **server-level access** to Plesk and **only works on:**
- Self-hosted Plesk servers
- Dedicated/managed Plesk servers where you have admin access
- Shared hosting is **NOT supported** - most providers don't expose the Plesk XML-RPC API to customers

If you're a customer on shared hosting, contact your provider to see if they support the Plesk API. If not, you'll need to use a different DNS provider that your hosting company supports (e.g., Cloudflare, Route53, etc.).

### Creating the API Key

On your Plesk server, create an API key for the certbot user:

```bash
plesk bin secret_key --create -login certbot
```

This will output the API key. Save it in a secure location.

### Credentials File

The credentials file e.g. `~/.config/letsencrypt/plesk.ini` should look like this:

```
dns_plesk_api_url = https://plesk-api-host:8443
dns_plesk_api_key = your-api-key-from-secret_key-command
dns_plesk_site_id = 5  # Optional: Plesk site ID (auto-detected if omitted)
```

**Important:** Set proper permissions on the credentials file:
```bash
chmod 600 ~/.config/letsencrypt/plesk.ini
```

Usage
-----

```
certbot certonly \
        --authenticator dns-plesk  \
        --dns-plesk-credentials ~/.config/letsencrypt/plesk.ini \
        --dns-plesk-propagation-seconds 30 \
        -d your-domain
```

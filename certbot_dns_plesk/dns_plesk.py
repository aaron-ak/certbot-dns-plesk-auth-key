"""DNS Authenticator for plesk."""

import logging
import requests
import xml.etree.ElementTree as ET
from urllib.parse import urlparse

from certbot import errors
from certbot.plugins import dns_common

logger = logging.getLogger(__name__)


class Authenticator(dns_common.DNSAuthenticator):
    """DNS Authenticator for plesk using direct API calls (API key only)."""

    description = (
        "Obtain certificates using a DNS TXT record by using the plesk dns api."
    )

    def __init__(self, *args, **kwargs):
        super(Authenticator, self).__init__(*args, **kwargs)
        self.credentials = None
        self.api_url = None
        self.api_key = None
        self.site_id = None

    @classmethod
    def add_parser_arguments(cls, add):
        super(Authenticator, cls).add_parser_arguments(
            add, default_propagation_seconds=30)
        add("credentials", help="plesk dns credentials ini file.")

    def more_info(self):
        return """
            This plugin configures a DNS TXT record to respond to a dns-01 challenge using
            the plesk DNS API with API key authentication.
            """

    def _setup_credentials(self):
        dns_common.validate_file_permissions(self.conf('credentials'))
        
        self.credentials = self._configure_credentials(
            'credentials',
            'plesk dns credentials ini file',
            {
                'api_url': 'URL to the Plesk Web UI, including the port (e.g. https://host:8443)',
                'api_key': 'Plesk API key for authentication',
            }
        )
        
        self.api_url = self.credentials.conf('api_url').strip()
        self.api_key = self.credentials.conf('api_key').strip()
        
        # Optional: site_id can be configured, otherwise will be auto-detected
        confobj = self.credentials.confobj
        site_id_value = confobj.get('dns_plesk_site_id') if 'dns_plesk_site_id' in confobj else None
        self.site_id = site_id_value.strip() if site_id_value else None

    def _perform(self, domain, validation_name, validation):
        self._get_plesk_client(domain).add_txt_record(domain, validation_name, validation)

    def _cleanup(self, domain, validation_name, validation):
        self._get_plesk_client(domain).del_txt_record(domain, validation_name, validation)

    def _get_plesk_client(self, domain):
        return _PleskClient(self.api_url, self.api_key, self.site_id, domain)


class _PleskClient:
    """Direct Plesk API client using XML-RPC with API key authentication."""

    def __init__(self, api_url, api_key, site_id, domain):
        self.api_key = api_key
        self.site_id = site_id
        self.domain = domain
        
        # Ensure API URL includes the agent.php endpoint
        if not api_url.endswith('/enterprise/control/agent.php'):
            if api_url.endswith('/'):
                self.api_url = api_url + 'enterprise/control/agent.php'
            else:
                self.api_url = api_url + '/enterprise/control/agent.php'
        else:
            self.api_url = api_url
        
        self.session = requests.Session()
        
        logger.debug(f'Initializing Plesk client for domain {domain}')
        logger.debug(f'API endpoint: {self.api_url}')

    def _request(self, xml_data):
        """Make a request to Plesk API."""
        headers = {
            'Content-Type': 'text/xml',
            'KEY': self.api_key
        }
        
        try:
            logger.debug(f'Plesk API request to {self.api_url}')
            response = self.session.post(
                self.api_url,
                data=xml_data.encode('utf-8'),
                headers=headers,
                timeout=30
            )
            response.raise_for_status()
            return response.text
        except requests.RequestException as e:
            logger.error(f'Plesk API error: {e}')
            raise errors.PluginError(f'Plesk API error: {e}')

    def _parse_response(self, response_xml):
        """Parse Plesk XML response."""
        try:
            logger.debug(f'Plesk response: {response_xml[:500]}')  # Log first 500 chars
            root = ET.fromstring(response_xml)
            
            # Check for errors in response
            system = root.find('system')
            if system is not None:
                status = system.find('status')
                if status is not None and status.text == 'error':
                    errtext = system.find('errtext')
                    errcode = system.find('errcode')
                    error_msg = errtext.text if errtext is not None else 'Unknown error'
                    error_code = errcode.text if errcode is not None else 'N/A'
                    raise errors.PluginError(f'Plesk error {error_code}: {error_msg}')
            
            return root
        except ET.ParseError as e:
            logger.error(f'Failed to parse Plesk response: {e}')
            logger.error(f'Full response: {response_xml}')
            raise errors.PluginError(f'Failed to parse Plesk response: {e}')

    def _get_site_id(self):
        """Get site ID for the base domain."""
        if self.site_id:
            return self.site_id
        
        # Extract base domain from full domain
        parts = self.domain.split('.')
        base_domain = '.'.join(parts[-2:])  # Get last two parts (e.g., example.com)
        
        logger.debug(f'Auto-detecting site ID for domain {base_domain}')
        
        xml_request = f'''<?xml version="1.0"?>
<packet version="1.6.9.1">
  <site>
    <get>
      <filter>
        <name>{base_domain}</name>
      </filter>
    </get>
  </site>
</packet>'''
        
        response_xml = self._request(xml_request)
        root = self._parse_response(response_xml)
        
        site_elem = root.find('.//site/get/result/id')
        if site_elem is not None and site_elem.text:
            site_id = site_elem.text
            logger.debug(f'Successfully auto-detected site ID: {site_id}')
            return site_id
        
        raise errors.PluginError(f'Could not find site ID for domain {base_domain}')

    def add_txt_record(self, domain, validation_name, validation):
        """Add a TXT record to Plesk DNS."""
        site_id = self._get_site_id()
        
        # Extract relative domain name (remove base domain)
        parts = domain.split('.')
        base_domain = '.'.join(parts[-2:])
        relative_name = validation_name.replace('.' + base_domain, '')
        
        logger.debug(f'Adding TXT record {relative_name} to site {site_id}')
        
        xml_request = f'''<?xml version="1.0"?>
<packet version="1.6.9.1">
  <dns>
    <add_rec>
      <site-id>{site_id}</site-id>
      <type>TXT</type>
      <host>{relative_name}</host>
      <value>{validation}</value>
    </add_rec>
  </dns>
</packet>'''
        
        response_xml = self._request(xml_request)
        self._parse_response(response_xml)
        
        logger.info(f'Successfully added TXT record {validation_name}')

    def del_txt_record(self, domain, validation_name, validation):
        """Delete a TXT record from Plesk DNS."""
        site_id = self._get_site_id()
        
        # Extract relative domain name (without the base domain)
        parts = domain.split('.')
        base_domain = '.'.join(parts[-2:])
        relative_name = validation_name.replace('.' + base_domain, '')
        
        # Plesk stores FQDNs with trailing dot, so we need to match with dot
        fqdn_to_find = validation_name + '.'
        
        logger.debug(f'Deleting TXT record {validation_name} (FQDN: {fqdn_to_find}) from site {site_id}')
        
        # Get all records for the site
        xml_request = f'''<?xml version="1.0"?>
<packet version="1.6.9.1">
  <dns>
    <get_rec>
      <filter>
        <site-id>{site_id}</site-id>
      </filter>
    </get_rec>
  </dns>
</packet>'''
        
        response_xml = self._request(xml_request)
        root = self._parse_response(response_xml)
        
        # Find our TXT record
        # Structure: result > [id, status, data > [host, type, value, etc]]
        record_id = None
        for result in root.findall('.//dns/get_rec/result'):
            # Get ID (sibling of data)
            id_elem = result.find('id')
            data_elem = result.find('data')
            
            if data_elem is None or id_elem is None:
                continue
            
            # Fields are inside data
            host_elem = data_elem.find('host')
            type_elem = data_elem.find('type')
            value_elem = data_elem.find('value')
            
            host_text = host_elem.text if host_elem is not None and host_elem.text else ''
            type_text = type_elem.text if type_elem is not None else ''
            
            # Match by host and type (value can be tricky if Plesk modifies it)
            if host_text == fqdn_to_find and type_text == 'TXT':
                record_id = id_elem.text
                logger.debug(f'Found TXT record for deletion. ID: {record_id}, Host: {host_text}')
                break
        
        if not record_id:
            logger.warning(f'TXT record {validation_name} not found for deletion')
            return
        
        # Delete the record
        logger.debug(f'Deleting record ID: {record_id}')
        xml_request = f'''<?xml version="1.0"?>
<packet version="1.6.9.1">
  <dns>
    <del_rec>
      <filter>
        <id>{record_id}</id>
      </filter>
    </del_rec>
  </dns>
</packet>'''
        
        response_xml = self._request(xml_request)
        self._parse_response(response_xml)
        
        logger.info(f'Successfully deleted TXT record {validation_name}')



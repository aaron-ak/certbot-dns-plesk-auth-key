"""Tests for certbot_dns_plesk.dns_plesk"""

import os
import unittest
import xml.etree.ElementTree as ET

from unittest import mock

from certbot.plugins import dns_test_common
from certbot.tests import util as test_util

API_URL = 'https://plesk.example.com:8443'
API_KEY = 'test-api-key-12345'
SITE_ID = '5'
DOMAIN = 'example.com'
VALIDATION_DOMAIN = '_acme-challenge.example.com'
VALIDATION_VALUE = 'test-validation-value-12345'


class AuthenticatorTest(test_util.TempDirTestCase,
                        dns_test_common.BaseAuthenticatorTest):
    """Test Authenticator class."""

    def setUp(self):
        super(AuthenticatorTest, self).setUp()

        from certbot_dns_plesk.dns_plesk import Authenticator

        # Create credentials file
        path = os.path.join(self.tempdir, 'plesk.ini')
        dns_test_common.write(
            {'plesk_api_url': API_URL,
             'plesk_api_key': API_KEY,
             'plesk_site_id': SITE_ID},
            path
        )

        self.config = mock.MagicMock(
            plesk_credentials=path,
            plesk_propagation_seconds=0)

        self.auth = Authenticator(self.config, 'plesk')

    def test_authenticator_desc(self):
        """Test authenticator description."""
        self.assertIn('plesk', self.auth.description.lower())

    def test_setup_credentials(self):
        """Test that credentials are loaded properly."""
        self.auth._setup_credentials()
        # URL stored as-is, normalization happens in _PleskClient
        self.assertEqual(self.auth.api_url, API_URL)
        self.assertEqual(self.auth.api_key, API_KEY)
        # site_id is optional and auto-detected if not provided
        # Just verify the credentials loaded without error

    @mock.patch('certbot_dns_plesk.dns_plesk._PleskClient')
    def test_perform(self, mock_client):
        """Test _perform calls add_txt_record."""
        mock_instance = mock.MagicMock()
        mock_client.return_value = mock_instance

        self.auth._perform(DOMAIN, VALIDATION_DOMAIN, VALIDATION_VALUE)

        mock_client.assert_called_once()
        mock_instance.add_txt_record.assert_called_once_with(
            DOMAIN, VALIDATION_DOMAIN, VALIDATION_VALUE)

    @mock.patch('certbot_dns_plesk.dns_plesk._PleskClient')
    def test_cleanup(self, mock_client):
        """Test _cleanup calls del_txt_record."""
        mock_instance = mock.MagicMock()
        mock_client.return_value = mock_instance

        self.auth._cleanup(DOMAIN, VALIDATION_DOMAIN, VALIDATION_VALUE)

        mock_client.assert_called_once()
        mock_instance.del_txt_record.assert_called_once_with(
            DOMAIN, VALIDATION_DOMAIN, VALIDATION_VALUE)


class PleskClientTest(unittest.TestCase):
    """Test _PleskClient class."""

    def setUp(self):
        from certbot_dns_plesk.dns_plesk import _PleskClient

        self.client = _PleskClient(
            api_url=API_URL,
            api_key=API_KEY,
            site_id=SITE_ID,
            domain=DOMAIN
        )

    def test_api_url_normalization(self):
        """Test that API URL gets the agent.php endpoint appended."""
        from certbot_dns_plesk.dns_plesk import _PleskClient

        # Test without trailing slash
        client = _PleskClient(API_URL, API_KEY, SITE_ID, DOMAIN)
        self.assertEqual(
            client.api_url,
            API_URL + '/enterprise/control/agent.php'
        )

        # Test with trailing slash
        client = _PleskClient(API_URL + '/', API_KEY, SITE_ID, DOMAIN)
        self.assertEqual(
            client.api_url,
            API_URL + '/enterprise/control/agent.php'
        )

        # Test already complete URL
        complete_url = API_URL + '/enterprise/control/agent.php'
        client = _PleskClient(complete_url, API_KEY, SITE_ID, DOMAIN)
        self.assertEqual(client.api_url, complete_url)

    @mock.patch('certbot_dns_plesk.dns_plesk.requests.Session')
    def test_add_txt_record(self, mock_session_class):
        """Test adding a TXT record."""
        mock_session = mock.MagicMock()
        mock_session_class.return_value = mock_session

        # Mock successful response
        response_xml = '''<?xml version="1.0"?>
<packet version="1.6.9.1">
  <dns>
    <add_rec>
      <status>ok</status>
      <id>12345</id>
    </add_rec>
  </dns>
</packet>'''
        mock_response = mock.MagicMock()
        mock_response.text = response_xml
        mock_session.post.return_value = mock_response

        # Execute
        from certbot_dns_plesk.dns_plesk import _PleskClient
        client = _PleskClient(API_URL, API_KEY, SITE_ID, DOMAIN)
        client.add_txt_record(DOMAIN, VALIDATION_DOMAIN, VALIDATION_VALUE)

        # Verify request was made with correct headers
        mock_session.post.assert_called_once()
        call_args = mock_session.post.call_args
        self.assertEqual(call_args[0][0], client.api_url)
        self.assertEqual(call_args[1]['headers']['KEY'], API_KEY)

    @mock.patch('certbot_dns_plesk.dns_plesk.requests.Session')
    def test_add_txt_record_error_response(self, mock_session_class):
        """Test handling error response when adding TXT record."""
        mock_session = mock.MagicMock()
        mock_session_class.return_value = mock_session

        # Mock error response
        response_xml = '''<?xml version="1.0"?>
<packet version="1.6.9.1">
  <system>
    <status>error</status>
    <errcode>1001</errcode>
    <errtext>Site not found</errtext>
  </system>
</packet>'''
        mock_response = mock.MagicMock()
        mock_response.text = response_xml
        mock_session.post.return_value = mock_response

        # Execute and verify exception
        from certbot_dns_plesk.dns_plesk import _PleskClient
        client = _PleskClient(API_URL, API_KEY, SITE_ID, DOMAIN)

        with self.assertRaises(Exception) as context:
            client.add_txt_record(DOMAIN, VALIDATION_DOMAIN, VALIDATION_VALUE)

        self.assertIn('Site not found', str(context.exception))

    @mock.patch('certbot_dns_plesk.dns_plesk.requests.Session')
    def test_del_txt_record(self, mock_session_class):
        """Test deleting a TXT record."""
        mock_session = mock.MagicMock()
        mock_session_class.return_value = mock_session

        # Mock get_rec response with our record
        get_response_xml = '''<?xml version="1.0"?>
<packet version="1.6.9.1">
  <dns>
    <get_rec>
      <result>
        <status>ok</status>
        <id>45932</id>
        <data>
          <site-id>5</site-id>
          <type>TXT</type>
          <host>_acme-challenge.example.com.</host>
          <value>test-validation-value-12345</value>
          <opt />
        </data>
      </result>
    </get_rec>
  </dns>
</packet>'''

        # Mock del_rec response
        del_response_xml = '''<?xml version="1.0"?>
<packet version="1.6.9.1">
  <dns>
    <del_rec>
      <status>ok</status>
    </del_rec>
  </dns>
</packet>'''

        mock_response = mock.MagicMock()
        mock_response.text = get_response_xml
        mock_session.post.return_value = mock_response

        # Execute get_rec
        from certbot_dns_plesk.dns_plesk import _PleskClient
        client = _PleskClient(API_URL, API_KEY, SITE_ID, DOMAIN)

        # First call returns get_rec
        mock_session.post.return_value.text = get_response_xml
        # Second call returns del_rec
        with mock.patch.object(client, '_request') as mock_request:
            mock_request.side_effect = [get_response_xml, del_response_xml]
            client.del_txt_record(DOMAIN, VALIDATION_DOMAIN, VALIDATION_VALUE)

            # Verify two requests were made (get_rec and del_rec)
            self.assertEqual(mock_request.call_count, 2)

    @mock.patch('certbot_dns_plesk.dns_plesk.requests.Session')
    def test_del_txt_record_not_found(self, mock_session_class):
        """Test deleting a TXT record that doesn't exist."""
        mock_session = mock.MagicMock()
        mock_session_class.return_value = mock_session

        # Mock get_rec response without our record
        response_xml = '''<?xml version="1.0"?>
<packet version="1.6.9.1">
  <dns>
    <get_rec>
      <result>
        <status>ok</status>
        <id>12345</id>
        <data>
          <site-id>5</site-id>
          <type>A</type>
          <host>example.com.</host>
          <value>1.2.3.4</value>
          <opt />
        </data>
      </result>
    </get_rec>
  </dns>
</packet>'''
        mock_response = mock.MagicMock()
        mock_response.text = response_xml
        mock_session.post.return_value = mock_response

        # Execute - should not raise, just log warning
        from certbot_dns_plesk.dns_plesk import _PleskClient
        client = _PleskClient(API_URL, API_KEY, SITE_ID, DOMAIN)

        with mock.patch.object(client, '_request', return_value=response_xml):
            # Should not raise an exception, just return silently
            client.del_txt_record(DOMAIN, VALIDATION_DOMAIN, VALIDATION_VALUE)


if __name__ == '__main__':
    unittest.main()  # pragma: no cover

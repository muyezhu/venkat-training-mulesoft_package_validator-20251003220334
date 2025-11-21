"""
Unit tests for validation fixes in MuleSoft package validator.
Tests for:
1. YAML validation avoiding false positives for 'key' in file declarations
2. Removal of INFO messages about Mule encrypted values
3. Proper validation of APIKit-generated flow names
"""
import unittest
import tempfile
import os
from lxml import etree
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mule_validator.configfile_validator import check_yaml_content_rules
from mule_validator.code_reviewer import check_flow_names


class TestYAMLValidationFixes(unittest.TestCase):
    """Test cases for YAML validation improvements."""
    
    def test_keystore_file_declarations_not_flagged(self):
        """Test that keystore file declarations are not flagged as sensitive."""
        yaml_content = """
                        https:
                        keystore:
                        file: eimulegen_keystore.jks
                        type: JKS
                        key:
                        file: private_key.pem
                    """
        with tempfile.NamedTemporaryFile(mode='w', suffix='.yaml', delete=False) as f:
            f.write(yaml_content)
            temp_file = f.name
        
        try:
            issues = check_yaml_content_rules(temp_file, project_uses_secure_properties=True)
            
            # Should not flag file declarations
            for issue in issues:
                self.assertNotIn('keystore.file', issue.lower())
                self.assertNotIn('key.file', issue.lower())
        finally:
            os.unlink(temp_file)
    
    def test_actual_keys_still_flagged(self):
        """Test that actual API keys and passwords are still flagged."""
        yaml_content = """
                        api:
                        apikey: someVeryLongSecretKey1234567890123456789012345
                        password: plainTextPassword
                        secretToken: anotherLongSecretToken123456789012345678901234
                    """
        with tempfile.NamedTemporaryFile(mode='w', suffix='.yaml', delete=False) as f:
            f.write(yaml_content)
            temp_file = f.name
        
        try:
            issues = check_yaml_content_rules(temp_file, project_uses_secure_properties=True)
            
            # Should flag actual sensitive data
            sensitive_found = any('apikey' in issue.lower() or 
                                 'password' in issue.lower() or 
                                 'token' in issue.lower() 
                                 for issue in issues)
            self.assertTrue(sensitive_found, "Should flag actual sensitive data")
        finally:
            os.unlink(temp_file)
    
    def test_no_info_messages_for_encrypted_values(self):
        """Test that INFO messages for encrypted values are not generated."""
        yaml_content = """
                        db:
                        password: "![encryptedPasswordValue123456]"
                        apikey: "![encryptedApiKey789012345678]"
                    """
        with tempfile.NamedTemporaryFile(mode='w', suffix='.yaml', delete=False) as f:
            f.write(yaml_content)
            temp_file = f.name
        
        try:
            issues = check_yaml_content_rules(temp_file, project_uses_secure_properties=True)
            
            # Should not have any INFO messages
            info_messages = [i for i in issues if i.startswith("INFO:")]
            self.assertEqual(len(info_messages), 0, "Should not generate INFO messages")
        finally:
            os.unlink(temp_file)


class TestAPIKitFlowNameValidation(unittest.TestCase):
    """Test cases for APIKit flow name validation."""
    
    def test_apikit_flow_with_camelcase_resource(self):
        """Test that APIKit flows with camelCase resources are not flagged."""
        xml_content = """<?xml version="1.0" encoding="UTF-8"?>
                        <mule xmlns="http://www.mulesoft.org/schema/mule/core">
                            <flow name="get:\\activeEmployees:abc-xyz-integrationServices-config"/>
                            <flow name="post:\\createEmployee:abc-xyz-integrationServices-config"/>
                            <flow name="delete:\\removeEmployee:api-config"/>
                        </mule>"""
        
        root = etree.fromstring(xml_content.encode('utf-8'))
        namespaces = {'mule': 'http://www.mulesoft.org/schema/mule/core'}
        
        issues = check_flow_names(root, namespaces)
        
        # Should not flag properly formatted APIKit flows
        for issue in issues:
            self.assertNotIn('activeEmployees', issue)
            self.assertNotIn('createEmployee', issue)
            self.assertNotIn('removeEmployee', issue)
    
    def test_apikit_flow_with_non_camelcase_resource(self):
        """Test that APIKit flows with non-camelCase resources are flagged."""
        xml_content = """<?xml version="1.0" encoding="UTF-8"?>
                         <mule xmlns="http://www.mulesoft.org/schema/mule/core">
                         <flow name="get:\\active_employees:abc-xyz-integrationServices-config"/>
                         <flow name="post:\\create-employee:abc-xyz-integrationServices-config"/>
                         <flow name="delete:\\REMOVE_EMPLOYEE:api-config"/>
                         </mule>"""
        
        root = etree.fromstring(xml_content.encode('utf-8'))
        namespaces = {'mule': 'http://www.mulesoft.org/schema/mule/core'}
        
        issues = check_flow_names(root, namespaces)
        
        # Should flag non-camelCase resources
        self.assertTrue(any('active_employees' in issue for issue in issues))
        self.assertTrue(any('create-employee' in issue for issue in issues))
        self.assertTrue(any('REMOVE_EMPLOYEE' in issue for issue in issues))
    
    def test_regular_flow_validation_unchanged(self):
        """Test that regular (non-APIKit) flow validation still works."""
        xml_content = """<?xml version="1.0" encoding="UTF-8"?>
                         <mule xmlns="http://www.mulesoft.org/schema/mule/core">
                         <flow name="processEmployeeData"/>
                         <flow name="Process-Employee-Data"/>
                         <flow name="process_employee_data"/>
                         </mule>"""
        
        root = etree.fromstring(xml_content.encode('utf-8'))
        namespaces = {'mule': 'http://www.mulesoft.org/schema/mule/core'}
        
        issues = check_flow_names(root, namespaces)
        
        # Should not flag proper camelCase
        self.assertFalse(any('processEmployeeData' in issue and 'does not comply' in issue 
                            for issue in issues))
        
        # Should flag non-camelCase
        self.assertTrue(any('Process-Employee-Data' in issue for issue in issues))
        self.assertTrue(any('process_employee_data' in issue for issue in issues))
    
    def test_apikit_main_and_console_flows(self):
        """Test that APIKit main and console flows are properly validated."""
        xml_content = """<?xml version="1.0" encoding="UTF-8"?>
                         <mule xmlns="http://www.mulesoft.org/schema/mule/core">
                         <flow name="abc-xyz-integrationServices-main"/>
                         <flow name="abc-xyz-integrationServices-console"/>
                         <flow name="apiMainFlow"/>
                         <flow name="apiConsoleFlow"/>
                         </mule>"""
        
        root = etree.fromstring(xml_content.encode('utf-8'))
        namespaces = {'mule': 'http://www.mulesoft.org/schema/mule/core'}
        
        issues = check_flow_names(root, namespaces)
        
        # Should flag non-camelCase main/console flows
        self.assertTrue(any('abc-xyz-integrationServices-main' in issue for issue in issues))
        self.assertTrue(any('abc-xyz-integrationServices-console' in issue for issue in issues))
        
        # Should not flag camelCase main/console flows
        self.assertFalse(any('apiMainFlow' in issue and 'does not comply' in issue 
                            for issue in issues))
        self.assertFalse(any('apiConsoleFlow' in issue and 'does not comply' in issue 
                            for issue in issues))


if __name__ == '__main__':
    unittest.main()
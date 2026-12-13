"""Check local Wazuh password fallback without exposing passwords in output."""

import unittest
from unittest.mock import patch

from collect_operation import ubuntu_password


class UbuntuPasswordTests(unittest.TestCase):
    def setUp(self):
        self.config = {"wazuh_user": "labadmin", "wazuh_host": "wazuh.test",
                       "wazuh_password": "shared-secret"}

    def test_single_config_password_works_for_ssh_and_sudo(self):
        with (patch.dict("os.environ", {"BAS_SSH_PASSWORD": "", "BAS_SUDO_PASSWORD": ""}),
              patch("collect_operation.getpass.getpass") as prompt):
            self.assertEqual(ubuntu_password(self.config, "ssh"), "shared-secret")
            self.assertEqual(ubuntu_password(self.config, "sudo"), "shared-secret")
            prompt.assert_not_called()

    def test_sudo_override_takes_precedence(self):
        self.config["wazuh_sudo_password"] = "sudo-secret"
        with patch.dict("os.environ", {"BAS_SUDO_PASSWORD": "env-secret"}):
            self.assertEqual(ubuntu_password(self.config, "sudo"), "env-secret")
        with patch.dict("os.environ", {"BAS_SUDO_PASSWORD": ""}):
            self.assertEqual(ubuntu_password(self.config, "sudo"), "sudo-secret")

    def test_blank_config_still_prompts(self):
        self.config["wazuh_password"] = ""
        with (patch.dict("os.environ", {"BAS_SSH_PASSWORD": ""}),
              patch("collect_operation.getpass.getpass", return_value="prompt-secret")):
            self.assertEqual(ubuntu_password(self.config, "ssh"), "prompt-secret")


if __name__ == "__main__":
    unittest.main()

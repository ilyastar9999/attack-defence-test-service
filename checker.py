#!/usr/bin/env python3

import sys
import os
import re
import requests
import random
import string

from checklib import *


class Checker(BaseChecker):
    vulns: int = 1
    timeout: int = 10
    uses_attack_data: bool = True

    def __init__(self, *args, **kwargs):
        super(Checker, self).__init__(*args, **kwargs)
        # Allow overriding port via env (default 5000)
        self.port = int(os.getenv('SERVICE_PORT', '5000'))
        # Precompile required flag format: [a-zA-Z0-9]{31}=
        self.flag_re = re.compile(r"^[A-Za-z0-9]{31}=")
        # Requests session with env proxies disabled to avoid 502 via proxies
        self.sess = requests.Session()
        try:
            # 'trust_env' is a private attr but widely used to disable env proxies
            self.sess.trust_env = False
        except Exception:
            pass

    def action(self, action, *args, **kwargs):
        super(Checker, self).action(action, *args, **kwargs)

    def check(self):
        """Check that the service is working correctly."""
        try:
            # Test 1: Check that we can get all flags (should return empty or existing flags)
            url = f'http://{self.host}:{self.port}/'
            response = self.sess.get(url, timeout=self.timeout)
            self.assert_eq(response.status_code, 200, Status.MUMBLE, "Failed to get flags")
            
            data = response.json()
            self.assert_in('flags', data, Status.MUMBLE, "Response missing 'flags' field")
            self.assert_in('count', data, Status.MUMBLE, "Response missing 'count' field")
            
            # Test 2: Put a random valid flag matching [a-zA-Z0-9]{31}=
            alnum = string.ascii_letters + string.digits
            test_flag = ''.join(random.choices(alnum, k=31)) + '='
            put_url = f'http://{self.host}:{self.port}/put'
            put_response = self.sess.put(
                put_url,
                json={'flag': test_flag},
                timeout=self.timeout
            )
            self.assert_eq(put_response.status_code, 201, Status.MUMBLE, "Failed to put flag")
            
            put_data = put_response.json()
            self.assert_in('id', put_data, Status.MUMBLE, "Put response missing 'id' field")
            
            # Test 3: Verify the flag was stored
            get_response = self.sess.get(url, timeout=self.timeout)
            self.assert_eq(get_response.status_code, 200, Status.MUMBLE, "Failed to get flags after put")
            
            get_data = get_response.json()
            flags_list = [f['flag'] for f in get_data['flags']]
            self.assert_in(test_flag, flags_list, Status.MUMBLE, "Stored flag not found in response")
            
            self.cquit(Status.OK)
            
        except requests.exceptions.ConnectionError:
            self.cquit(Status.DOWN, "Connection failed", "Cannot connect to service")
        except requests.exceptions.Timeout:
            self.cquit(Status.DOWN, "Timeout", "Service timeout")
        except Exception as e:
            self.cquit(Status.MUMBLE, "Check failed", str(e))

    def put(self, flag_id: str, flag: str, vuln: str):
        """Put a flag into the service."""
        try:
            # Validate incoming flag format to catch misconfigured generators upstream
            if not self.flag_re.fullmatch(flag or ''):
                self.cquit(Status.MUMBLE, "Invalid flag format", "Expected [A-Za-z0-9]{31}=")
                return
            url = f'http://{self.host}:{self.port}/put'
            response = self.sess.put(
                url,
                json={'flag': flag},
                timeout=self.timeout
            )
            
            self.assert_eq(response.status_code, 201, Status.MUMBLE, "Failed to put flag")
            
            data = response.json()
            self.assert_in('id', data, Status.MUMBLE, "Put response missing 'id' field")
            
            flag_id = str(data['id'])
            
            self.cquit(Status.OK, flag_id, flag_id)
            
        except requests.exceptions.ConnectionError:
            self.cquit(Status.DOWN, "Connection failed", "Cannot connect to service")
        except requests.exceptions.Timeout:
            self.cquit(Status.DOWN, "Timeout", "Service timeout")
        except Exception as e:
            self.cquit(Status.MUMBLE, "Put failed", str(e))

    def get(self, flag_id: str, flag: str, vuln: str):
        """Get a flag from the service and verify it."""
        try:
            url = f'http://{self.host}:{self.port}/'
            response = self.sess.get(url, timeout=self.timeout)
            
            self.assert_eq(response.status_code, 200, Status.CORRUPT, "Failed to get flags")
            
            data = response.json()
            self.assert_in('flags', data, Status.CORRUPT, "Response missing 'flags' field")
            
            # Find the flag by ID
            flag_found = False
            for flag_entry in data['flags']:
                if str(flag_entry['id']) == flag_id:
                    self.assert_eq(flag_entry['flag'], flag, Status.CORRUPT, "Flag mismatch")
                    flag_found = True
                    break
            
            self.assert_eq(flag_found, True, Status.CORRUPT, "Flag not found")
            
            self.cquit(Status.OK)
            
        except requests.exceptions.ConnectionError:
            self.cquit(Status.DOWN, "Connection failed", "Cannot connect to service")
        except requests.exceptions.Timeout:
            self.cquit(Status.DOWN, "Timeout", "Service timeout")
        except Exception as e:
            self.cquit(Status.CORRUPT, "Get failed", str(e))


if __name__ == '__main__':
    c = Checker(sys.argv[2])

    try:
        c.action(sys.argv[1], *sys.argv[3:])
    except c.get_check_finished_exception():
        cquit(Status(c.status), c.public, c.private)
    except Exception as e:
        cquit(Status.MUMBLE, str(e), str(e))

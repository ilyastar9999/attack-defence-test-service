#!/usr/bin/env python3

import sys
import time
import copy
import requests
import json
import random
import string

argv = copy.deepcopy(sys.argv)


class Status:
    """Service status codes for attack-defense"""
    OK = 101
    CORRUPT = 102
    MUMBLE = 103
    DOWN = 104


class CheckFinished(Exception):
    """Exception raised when check is finished"""
    pass


def rnd_string(length: int) -> str:
    """Generate a random alphanumeric string"""
    return ''.join(random.choices(string.ascii_letters + string.digits, k=length))


def generate_flag() -> str:
    """Generate a flag in A/D format: 31 alnum chars + '='"""
    return rnd_string(31) + '='


class BaseChecker:
    """Base checker class for attack-defense services"""
    
    def __init__(self, host: str):
        self.host = host
        self.port = 5000
        self.timeout = 5
        self.status = Status.OK
        self.public = ""
        self.private = ""
    
    def cquit(self, status: int, public: str = "", private: str = ""):
        """Exit with status code and messages"""
        self.status = status
        self.public = public
        self.private = private
        raise CheckFinished()
    
    def get_check_finished_exception(self):
        """Return exception class for clean exit"""
        return CheckFinished
    
    def assert_eq(self, a, b, msg: str, status: int):
        """Assert equality and quit with status if not equal"""
        if a != b:
            self.cquit(status, msg, f"{msg}: {a} != {b}")
    
    def action(self, action: str, *args, **kwargs):
        """Route action to appropriate method"""
        actions = {
            'check': self.check,
            'put': self.put,
            'get': self.get
        }
        
        if action not in actions:
            self.cquit(Status.MUMBLE, "Invalid action", f"Unknown action: {action}")
        
        actions[action](*args, **kwargs)


class Checker(BaseChecker):
    """Checker for flag storage service"""
    
    vulns: int = 1
    timeout: int = 5
    uses_attack_data: bool = True
    
    def __init__(self, *args, **kwargs):
        super(Checker, self).__init__(*args, **kwargs)
        self.base_url = f"http://{self.host}:{self.port}"
    
    def action(self, action, *args, **kwargs):
        try:
            super(Checker, self).action(action, *args, **kwargs)
        except CheckFinished:
            raise
        except requests.exceptions.ConnectionError:
            self.cquit(Status.DOWN, "Connection failed", "Cannot connect to service")
        except requests.exceptions.Timeout:
            self.cquit(Status.DOWN, "Timeout", "Service timeout")
        except Exception as e:
            self.cquit(Status.MUMBLE, "Unexpected error", str(e))
    
    def check(self):
        """Check if service is working correctly"""
        try:
            # Test 1: Check if service is up and responding
            response = requests.get(self.base_url, timeout=self.timeout)
            if response.status_code != 200:
                self.cquit(Status.MUMBLE, "Invalid response", f"GET / returned {response.status_code}")
            
            # Test 2: Verify response structure
            data = response.json()
            if 'flags' not in data or 'count' not in data:
                self.cquit(Status.MUMBLE, "Invalid response format", "Missing required fields")
            
            # Test 3: Put a test flag
            test_flag = generate_flag()
            put_response = requests.post(
                f"{self.base_url}/put",
                json={'flag': test_flag},
                timeout=self.timeout
            )
            
            if put_response.status_code != 201:
                self.cquit(Status.MUMBLE, "Cannot put flag", f"PUT returned {put_response.status_code}")
            
            put_data = put_response.json()
            if 'id' not in put_data:
                self.cquit(Status.MUMBLE, "Invalid put response", "Missing flag ID")
            
            # Test 4: Verify flag was stored
            time.sleep(0.5)  # Small delay to ensure DB write
            get_response = requests.get(self.base_url, timeout=self.timeout)
            get_data = get_response.json()
            
            flags = [f['flag'] for f in get_data['flags']]
            if test_flag not in flags:
                self.cquit(Status.CORRUPT, "Flag not found", "Stored flag not retrieved")
            
            self.cquit(Status.OK)
            
        except requests.exceptions.RequestException as e:
            self.cquit(Status.DOWN, "Service error", str(e))
    
    def put(self, flag_id: str, flag: str, vuln: str):
        """Store a flag in the service"""
        try:
            response = requests.post(
                f"{self.base_url}/put",
                json={'flag': flag},
                timeout=self.timeout
            )
            
            if response.status_code != 201:
                self.cquit(Status.MUMBLE, "Cannot store flag", f"PUT returned {response.status_code}")
            
            data = response.json()
            if 'id' not in data:
                self.cquit(Status.MUMBLE, "Invalid response", "Missing flag ID in response")
            
            stored_id = str(data['id'])
            self.cquit(Status.OK, stored_id, stored_id)
            
        except requests.exceptions.RequestException as e:
            self.cquit(Status.DOWN, "Service error", str(e))
    
    def get(self, flag_id: str, flag: str, vuln: str):
        """Retrieve and verify a flag from the service"""
        try:
            response = requests.get(self.base_url, timeout=self.timeout)
            
            if response.status_code != 200:
                self.cquit(Status.CORRUPT, "Cannot get flags", f"GET returned {response.status_code}")
            
            data = response.json()
            if 'flags' not in data:
                self.cquit(Status.CORRUPT, "Invalid response", "Missing flags in response")
            
            # Find flag by ID
            stored_flag = None
            for flag_entry in data['flags']:
                if str(flag_entry['id']) == flag_id:
                    stored_flag = flag_entry['flag']
                    break
            
            if stored_flag is None:
                self.cquit(Status.CORRUPT, "Flag not found", f"Flag with ID {flag_id} not found")
            
            self.assert_eq(stored_flag, flag, "Flag mismatch", Status.CORRUPT)
            self.cquit(Status.OK)
            
        except requests.exceptions.RequestException as e:
            self.cquit(Status.DOWN, "Service error", str(e))


def cquit(status: int, public: str = "", private: str = ""):
    """Exit with status code"""
    print(public)
    sys.stderr.write(private + "\n")
    sys.exit(status)


if __name__ == "__main__":
    if len(argv) < 3:
        print("Usage: checker.py <action> <host> [flag_id] [flag] [vuln]")
        sys.exit(Status.MUMBLE)
    
    c = Checker(argv[2])
    
    try:
        c.action(argv[1], *argv[3:])
    except CheckFinished:
        cquit(c.status, c.public, c.private)

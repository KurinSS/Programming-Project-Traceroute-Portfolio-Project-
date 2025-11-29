# TracerouteTest.py
from IcmpHelperLibrary import IcmpHelperLibrary
import sys

def test_ping():
    """Test ping functionality with statistics"""
    print("=== Testing Ping Functionality ===")
    icmp = IcmpHelperLibrary()
    
    # Test different hosts
    hosts = [
        "www.google.com",
        "www.github.com", 
        "gaia.cs.umass.edu"
    ]
    
    for host in hosts:
        print(f"\nPinging {host}:")
        icmp.sendPing(host, count=4)

def test_traceroute():
    """Test traceroute functionality with different hosts"""
    print("\n=== Testing Traceroute Functionality ===")
    icmp = IcmpHelperLibrary()
    
    # Test hosts on different continents
    hosts = [
        "www.google.com",           # North America
        "www.baidu.com",            # Asia
        "www.bbc.co.uk",            # Europe
        "www.uio.no"                # Europe (Norway)
    ]
    
    for host in hosts:
        print(f"\nTraceroute to {host}:")
        try:
            icmp.traceRoute(host, max_hops=20)
        except Exception as e:
            print(f"Error tracing {host}: {e}")

def test_error_messages():
    """Test ICMP error message functionality"""
    print("\n=== Testing ICMP Error Messages ===")
    
    # Test various ICMP type/code combinations
    test_cases = [
        (0, 0),   # Echo Reply
        (3, 0),   # Destination Network Unreachable
        (3, 1),   # Destination Host Unreachable
        (3, 3),   # Destination Port Unreachable
        (11, 0),  # TTL Expired
        (11, 1),  # Fragment Reassembly Time Exceeded
    ]
    
    for icmp_type, icmp_code in test_cases:
        message = IcmpHelperLibrary.get_icmp_error_message(icmp_type, icmp_code)
        print(f"Type {icmp_type}, Code {icmp_code}: {message}")

if __name__ == "__main__":
    # Run all tests
    test_ping()
    test_traceroute() 
    test_error_messages()
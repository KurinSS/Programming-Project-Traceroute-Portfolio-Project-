# Programming-Project-Traceroute-Portfolio-Project-
This project provides a Python-based library for conducting network diagnostics, specifically implementing ping and traceroute functionality by crafting and parsing raw ICMP packets.  OverviewThe library allows for the creation, transmission, and validation of ICMP Echo Request and Echo Reply packets. It includes mechanisms for calculating checksums, handling timeouts, and parsing various ICMP error messages.  Key Features

Raw Socket Implementation: Utilizes raw sockets to send and receive custom ICMP packets at the network layer.  
Custom Echo Requests: Ability to build and send ICMP Type 8 (Echo Request) packets.  
Validation Logic: Automated validation of ICMP Echo Reply packets against original request data (identifier, sequence number, and payload).  
Diagnostic Tools:sendPing(): Performs standard connectivity checks with RTT and packet loss statistics.  
traceRoute(): Maps the path to a destination host by systematically incrementing the Time-to-Live (TTL) field. 
Error Handling: Decodes and displays ICMP error messages, such as "Destination Unreachable" or "TTL Expired in Transit". 
Library StructureIcmpHelperLibrary Class: The primary interface for performing network diagnostics.  
IcmpPacket Class: Handles the building, packing, and transmission of ICMP request packets. 
IcmpPacket_EchoReply Class: Manages the unpacking and validation of incoming ICMP reply data.  UsageTo use the library, instantiate the IcmpHelperLibrary class and call the desired diagnostic
function:Pythonfrom IcmpHelperLibrary import IcmpHelperLibrary

icmpHelper = IcmpHelperLibrary()

# Run a ping test
icmpHelper.sendPing("www.google.com")

# Run a traceroute test
icmpHelper.traceRoute("www.google.com")
Technical RequirementsPython 3.xOperating System Privileges: Because this project uses SOCK_RAW, it typically requires administrative or root privileges to execute successfully on most operating systems

# IcmpHelperLibrary.py
import os
from socket import *
import struct
import time
import select
import random
import sys


# #################################################################################################################### #
# Class IcmpHelperLibrary                                                                                              #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
# #################################################################################################################### #
class IcmpHelperLibrary:
    # ################################################################################################################ #
    # Class IcmpPacket                                                                                                 #
    #                                                                                                                  #
    # References:                                                                                                      #
    # https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml                                           #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    # ################################################################################################################ #
    class IcmpPacket:
        # ############################################################################################################ #
        # IcmpPacket Class Scope Variables                                                                             #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        # ############################################################################################################ #
        __icmpTarget = ""               # Remote Host
        __destinationIpAddress = ""     # Remote Host IP Address
        __header = b''                  # Header after byte packing
        __data = b''                    # Data after encoding
        __dataRaw = ""                  # Raw string data before encoding
        __icmpType = 0                  # Valid values are 0-255 (unsigned int, 8 bits)
        __icmpCode = 0                  # Valid values are 0-255 (unsigned int, 8 bits)
        __packetChecksum = 0            # Valid values are 0-65535 (unsigned short, 16 bits)
        __packetIdentifier = 0          # Valid values are 0-65535 (unsigned short, 16 bits)
        __packetSequenceNumber = 0      # Valid values are 0-65535 (unsigned short, 16 bits)
        __ipTimeout = 4
        __ttl = 255                     # Time to live

        __DEBUG_IcmpPacket = False      # Allows for debug output

        # ############################################################################################################ #
        # IcmpPacket Class Getters                                                                                     #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        # ############################################################################################################ #
        def getIcmpTarget(self):
            return self.__icmpTarget

        def getDataRaw(self):
            return self.__dataRaw

        def getIcmpType(self):
            return self.__icmpType

        def getIcmpCode(self):
            return self.__icmpCode

        def getPacketChecksum(self):
            return self.__packetChecksum

        def getPacketIdentifier(self):
            return self.__packetIdentifier

        def getPacketSequenceNumber(self):
            return self.__packetSequenceNumber

        def getTtl(self):
            return self.__ttl

        def getData(self):
            return self.__data

        # ############################################################################################################ #
        # IcmpPacket Class Setters                                                                                     #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        # ############################################################################################################ #
        def setIcmpTarget(self, icmpTarget):
            self.__icmpTarget = icmpTarget

            # Only attempt to get destination address if it is not whitespace
            if len(self.__icmpTarget.strip()) > 0:
                try:
                    self.__destinationIpAddress = gethostbyname(self.__icmpTarget.strip())
                except:
                    self.__destinationIpAddress = self.__icmpTarget.strip()

        def setIcmpType(self, icmpType):
            self.__icmpType = icmpType

        def setIcmpCode(self, icmpCode):
            self.__icmpCode = icmpCode

        def setPacketChecksum(self, packetChecksum):
            self.__packetChecksum = packetChecksum

        def setPacketIdentifier(self, packetIdentifier):
            self.__packetIdentifier = packetIdentifier

        def setPacketSequenceNumber(self, sequenceNumber):
            self.__packetSequenceNumber = sequenceNumber

        def setTtl(self, ttl):
            self.__ttl = ttl

        def setDataRaw(self, data):
            self.__dataRaw = data

        # ############################################################################################################ #
        # IcmpPacket Class Private Functions                                                                           #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        # ############################################################################################################ #
        def __recalculateChecksum(self):
            print("calculateChecksum Started...") if self.__DEBUG_IcmpPacket else 0
            packetAsByteData = b''.join([self.__header, self.__data])
            checksum = 0

            # This checksum function will work with pairs of values with two separate 16 bit segments. Any remaining
            # 16 bit segment will be handled on the upper end of the 32 bit segment.
            countTo = (len(packetAsByteData) // 2) * 2

            # Calculate checksum for all paired segments
            print(f'{"Count":10} {"Value":10} {"Sum":10}') if self.__DEBUG_IcmpPacket else 0
            count = 0
            while count < countTo:
                thisVal = packetAsByteData[count + 1] * 256 + packetAsByteData[count]
                checksum = checksum + thisVal
                checksum = checksum & 0xffffffff        # Capture 16 bit checksum as 32 bit value
                print(f'{count:10} {hex(thisVal):10} {hex(checksum):10}') if self.__DEBUG_IcmpPacket else 0
                count = count + 2

            # Calculate checksum for remaining segment (if there are any)
            if countTo < len(packetAsByteData):
                thisVal = packetAsByteData[len(packetAsByteData) - 1]
                checksum = checksum + thisVal
                checksum = checksum & 0xffffffff        # Capture as 32 bit value
                print(count, "\t", hex(thisVal), "\t", hex(checksum)) if self.__DEBUG_IcmpPacket else 0

            # Add 1's Complement Rotation to original checksum
            checksum = (checksum >> 16) + (checksum & 0xffff)   # Rotate and add to base 16 bits
            checksum = (checksum >> 16) + checksum              # Rotate and add

            answer = ~checksum                  # Invert bits
            answer = answer & 0xffff            # Trim to 16 bit value
            answer = answer >> 8 | (answer << 8 & 0xff00)
            print("Checksum: ", hex(answer)) if self.__DEBUG_IcmpPacket else 0

            self.setPacketChecksum(answer)

        def __packHeader(self):
            # The following header is based on http://www.networksorcery.com/enp/protocol/icmp/msg8.htm
            # Type = 8 bits
            # Code = 8 bits
            # ICMP Header Checksum = 16 bits
            # Identifier = 16 bits
            # Sequence Number = 16 bits
            self.__header = struct.pack("!BBHHH",
                                   self.getIcmpType(),              #  8 bits / 1 byte  / Format code B
                                   self.getIcmpCode(),              #  8 bits / 1 byte  / Format code B
                                   self.getPacketChecksum(),        # 16 bits / 2 bytes / Format code H
                                   self.getPacketIdentifier(),      # 16 bits / 2 bytes / Format code H
                                   self.getPacketSequenceNumber()   # 16 bits / 2 bytes / Format code H
                                   )

        def __encodeData(self):
            data_time = struct.pack("d", time.time())               # Used to track overall round trip time
                                                                    # time.time() creates a 64 bit value of 8 bytes
            dataRawEncoded = self.getDataRaw().encode("utf-8")

            self.__data = data_time + dataRawEncoded

        def __packAndRecalculateChecksum(self):
            # Checksum is calculated with the following sequence to confirm data in up to date
            self.__packHeader()                 # packHeader() and encodeData() transfer data to their respective bit
                                                # locations, otherwise, the bit sequences are empty or incorrect.
            self.__encodeData()
            self.__recalculateChecksum()        # Result will set new checksum value
            self.__packHeader()                 # Header is rebuilt to include new checksum value

        # ############################################################################################################ #
        # IcmpPacket Class Public Functions                                                                            #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        # ############################################################################################################ #
        def buildPacket_echoRequest(self, packetIdentifier, packetSequenceNumber, data=None):
            self.setIcmpType(8)
            self.setIcmpCode(0)
            self.setPacketIdentifier(packetIdentifier)
            self.setPacketSequenceNumber(packetSequenceNumber)
            if data:
                self.setDataRaw(data)
            else:
                self.setDataRaw("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
            self.__packAndRecalculateChecksum()

        def sendEchoRequest(self, timeout=4):
            if len(self.__icmpTarget.strip()) <= 0 | len(self.__destinationIpAddress.strip()) <= 0:
                self.setIcmpTarget("127.0.0.1")

            print("Pinging (" + self.__icmpTarget + ") " + self.__destinationIpAddress)

            mySocket = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP)
            mySocket.settimeout(timeout)
            mySocket.bind(("", 0))
            mySocket.setsockopt(IPPROTO_IP, IP_TTL, struct.pack('I', self.getTtl()))  # Unsigned int - 4 bytes
            try:
                mySocket.sendto(b''.join([self.__header, self.__data]), (self.__destinationIpAddress, 0))
                timeLeft = timeout
                pingStartTime = time.time()
                startedSelect = time.time()
                whatReady = select.select([mySocket], [], [], timeLeft)
                endSelect = time.time()
                howLongInSelect = (endSelect - startedSelect)
                if whatReady[0] == []:  # Timeout
                    print("  *        *        *        *        *    Request timed out.")
                    mySocket.close()
                    return None, None, None
                recvPacket, addr = mySocket.recvfrom(1024)  # recvPacket - bytes object representing data received
                # addr  - address of socket sending data
                timeReceived = time.time()
                timeLeft = timeLeft - howLongInSelect
                if timeLeft <= 0:
                    print("  *        *        *        *        *    Request timed out (By no remaining time left).")
                    mySocket.close()
                    return None, None, None

                # Fetch the ICMP type and code from the received packet
                icmpType, icmpCode = recvPacket[20:22]

                # Create reply packet for validation
                icmpReplyPacket = IcmpHelperLibrary.IcmpPacket_EchoReply(recvPacket)
                
                # Validate if this is a reply to our original packet
                if icmpType == 0:  # Echo Reply
                    is_valid = self.__validateIcmpReplyPacketWithOriginalPingData(icmpReplyPacket)
                    if is_valid:
                        icmpReplyPacket.printResultToConsole(self.getTtl(), timeReceived, addr)
                    else:
                        print("  TTL=%d    RTT=%.0f ms    %s    Invalid Echo Reply" % 
                              (self.getTtl(), (timeReceived - pingStartTime) * 1000, addr[0]))
                    mySocket.close()
                    return icmpReplyPacket, timeReceived - pingStartTime, addr[0]

                elif icmpType == 11:  # Time Exceeded
                    print("  TTL=%d    RTT=%.0f ms    %s    %s" %
                          (self.getTtl(), (timeReceived - pingStartTime) * 1000, addr[0],
                           IcmpHelperLibrary.get_icmp_error_message(icmpType, icmpCode)))
                    mySocket.close()
                    return "TIME_EXCEEDED", timeReceived - pingStartTime, addr[0]

                elif icmpType == 3:  # Destination Unreachable
                    print("  TTL=%d    RTT=%.0f ms    %s    %s" %
                          (self.getTtl(), (timeReceived - pingStartTime) * 1000, addr[0],
                           IcmpHelperLibrary.get_icmp_error_message(icmpType, icmpCode)))
                    mySocket.close()
                    return "DEST_UNREACHABLE", timeReceived - pingStartTime, addr[0]

                else:
                    print("  TTL=%d    RTT=%.0f ms    %s    Type=%d Code=%d" %
                          (self.getTtl(), (timeReceived - pingStartTime) * 1000, addr[0], icmpType, icmpCode))
                    mySocket.close()
                    return "OTHER", timeReceived - pingStartTime, addr[0]

            except timeout:
                print("  *        *        *        *        *    Request timed out (By Exception).")
                mySocket.close()
                return None, None, None
            except Exception as e:
                print(f"  Error: {e}")
                mySocket.close()
                return None, None, None

        def __validateIcmpReplyPacketWithOriginalPingData(self, icmpReplyPacket):
            # Validate sequence number
            expected_seq = self.getPacketSequenceNumber()
            actual_seq = icmpReplyPacket.getIcmpSequenceNumber()
            seq_valid = (expected_seq == actual_seq)
            icmpReplyPacket.setIcmpSequenceNumber_isValid(seq_valid)
            
            if self.__DEBUG_IcmpPacket:
                print(f"DEBUG: Sequence Number - Expected: {expected_seq}, Actual: {actual_seq}, Valid: {seq_valid}")
            
            # Validate identifier
            expected_id = self.getPacketIdentifier()
            actual_id = icmpReplyPacket.getIcmpIdentifier()
            id_valid = (expected_id == actual_id)
            icmpReplyPacket.setIcmpIdentifier_isValid(id_valid)
            
            if self.__DEBUG_IcmpPacket:
                print(f"DEBUG: Identifier - Expected: {expected_id}, Actual: {actual_id}, Valid: {id_valid}")
            
            # Validate data
            expected_data = self.getDataRaw().encode("utf-8")
            actual_data = icmpReplyPacket.getIcmpData().encode("utf-8")
            data_valid = (expected_data == actual_data)
            icmpReplyPacket.setIcmpData_isValid(data_valid)
            
            if self.__DEBUG_IcmpPacket:
                print(f"DEBUG: Data - Expected: {expected_data}, Actual: {actual_data}, Valid: {data_valid}")
                if not data_valid:
                    print(f"DEBUG: Data length - Expected: {len(expected_data)}, Actual: {len(actual_data)}")
            
            # Validate type (should be 0 for echo reply)
            type_valid = (icmpReplyPacket.getIcmpType() == 0)
            icmpReplyPacket.setIcmpType_isValid(type_valid)
            
            if self.__DEBUG_IcmpPacket:
                print(f"DEBUG: Type - Expected: 0, Actual: {icmpReplyPacket.getIcmpType()}, Valid: {type_valid}")
            
            # Validate code (should be 0 for echo reply)
            code_valid = (icmpReplyPacket.getIcmpCode() == 0)
            icmpReplyPacket.setIcmpCode_isValid(code_valid)
            
            if self.__DEBUG_IcmpPacket:
                print(f"DEBUG: Code - Expected: 0, Actual: {icmpReplyPacket.getIcmpCode()}, Valid: {code_valid}")
            
            # Set overall validity
            overall_valid = seq_valid and id_valid and data_valid and type_valid and code_valid
            icmpReplyPacket.setIsValidResponse(overall_valid)
            
            return overall_valid

        def printIcmpPacketHeader_hex(self):
            print("Header Size: ", len(self.__header))
            for i in range(len(self.__header)):
                print("i=", i, " --> ", self.__header[i:i+1].hex())

        def printIcmpPacketData_hex(self):
            print("Data Size: ", len(self.__data))
            for i in range(len(self.__data)):
                print("i=", i, " --> ", self.__data[i:i + 1].hex())

        def printIcmpPacket_hex(self):
            print("Printing packet in hex...")
            self.printIcmpPacketHeader_hex()
            self.printIcmpPacketData_hex()

    # ################################################################################################################ #
    # Class IcmpPacket_EchoReply                                                                                       #
    #                                                                                                                  #
    # References:                                                                                                      #
    # http://www.networksorcery.com/enp/protocol/icmp/msg0.htm                                                         #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    # ################################################################################################################ #
    class IcmpPacket_EchoReply:
        # ############################################################################################################ #
        # IcmpPacket_EchoReply Class Scope Variables                                                                   #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        # ############################################################################################################ #
        __recvPacket = b''
        __isValidResponse = False
        __icmpType_isValid = False
        __icmpCode_isValid = False
        __icmpIdentifier_isValid = False
        __icmpSequenceNumber_isValid = False
        __icmpData_isValid = False

        # ############################################################################################################ #
        # IcmpPacket_EchoReply Constructors                                                                            #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        # ############################################################################################################ #
        def __init__(self, recvPacket):
            self.__recvPacket = recvPacket

        # ############################################################################################################ #
        # IcmpPacket_EchoReply Getters                                                                                 #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        # ############################################################################################################ #
        def getIcmpType(self):
            return self.__unpackByFormatAndPosition("B", 20)

        def getIcmpCode(self):
            return self.__unpackByFormatAndPosition("B", 21)

        def getIcmpHeaderChecksum(self):
            return self.__unpackByFormatAndPosition("H", 22)

        def getIcmpIdentifier(self):
            return self.__unpackByFormatAndPosition("H", 24)

        def getIcmpSequenceNumber(self):
            return self.__unpackByFormatAndPosition("H", 26)

        def getDateTimeSent(self):
            return self.__unpackByFormatAndPosition("d", 28)

        def getIcmpData(self):
            return self.__recvPacket[36:].decode('utf-8')

        def isValidResponse(self):
            return self.__isValidResponse

        def getIcmpType_isValid(self):
            return self.__icmpType_isValid

        def getIcmpCode_isValid(self):
            return self.__icmpCode_isValid

        def getIcmpIdentifier_isValid(self):
            return self.__icmpIdentifier_isValid

        def getIcmpSequenceNumber_isValid(self):
            return self.__icmpSequenceNumber_isValid

        def getIcmpData_isValid(self):
            return self.__icmpData_isValid

        # ############################################################################################################ #
        # IcmpPacket_EchoReply Setters                                                                                 #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        # ############################################################################################################ #
        def setIsValidResponse(self, booleanValue):
            self.__isValidResponse = booleanValue

        def setIcmpType_isValid(self, valid):
            self.__icmpType_isValid = valid

        def setIcmpCode_isValid(self, valid):
            self.__icmpCode_isValid = valid

        def setIcmpIdentifier_isValid(self, valid):
            self.__icmpIdentifier_isValid = valid

        def setIcmpSequenceNumber_isValid(self, valid):
            self.__icmpSequenceNumber_isValid = valid

        def setIcmpData_isValid(self, valid):
            self.__icmpData_isValid = valid

        # ############################################################################################################ #
        # IcmpPacket_EchoReply Private Functions                                                                       #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        # ############################################################################################################ #
        def __unpackByFormatAndPosition(self, formatCode, basePosition):
            numberOfbytes = struct.calcsize(formatCode)
            return struct.unpack("!" + formatCode, self.__recvPacket[basePosition:basePosition + numberOfbytes])[0]

        # ############################################################################################################ #
        # IcmpPacket_EchoReply Public Functions                                                                        #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        # ############################################################################################################ #
        def printResultToConsole(self, ttl, timeReceived, addr):
            bytes = struct.calcsize("d")
            timeSent = struct.unpack("d", self.__recvPacket[28:28 + bytes])[0]
            rtt = (timeReceived - timeSent) * 1000
            
            # Check if response is valid and show error details if not
            if self.isValidResponse():
                print("  TTL=%d    RTT=%.0f ms    Type=%d    Code=%d        Identifier=%d    Sequence Number=%d    %s" %
                      (ttl, rtt, self.getIcmpType(), self.getIcmpCode(),
                       self.getIcmpIdentifier(), self.getIcmpSequenceNumber(), addr[0]))
            else:
                error_details = []
                if not self.getIcmpType_isValid():
                    error_details.append("Type mismatch")
                if not self.getIcmpCode_isValid():
                    error_details.append("Code mismatch")
                if not self.getIcmpIdentifier_isValid():
                    error_details.append("Identifier mismatch")
                if not self.getIcmpSequenceNumber_isValid():
                    error_details.append("Sequence mismatch")
                if not self.getIcmpData_isValid():
                    error_details.append("Data mismatch")
                
                print("  TTL=%d    RTT=%.0f ms    %s    INVALID: %s" % 
                      (ttl, rtt, addr[0], ", ".join(error_details)))

    # ################################################################################################################ #
    # Class IcmpHelperLibrary                                                                                          #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    # ################################################################################################################ #

    # ################################################################################################################ #
    # IcmpHelperLibrary Class Scope Variables                                                                          #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    # ################################################################################################################ #
    __DEBUG_IcmpHelperLibrary = False                  # Allows for debug output
    __icmp_error_messages = {
        0: {0: "Echo Reply"},
        3: {
            0: "Destination Network Unreachable",
            1: "Destination Host Unreachable", 
            2: "Destination Protocol Unreachable",
            3: "Destination Port Unreachable",
            4: "Fragmentation Required",
            5: "Source Route Failed",
            6: "Destination Network Unknown",
            7: "Destination Host Unknown",
            9: "Network Administratively Prohibited",
            10: "Host Administratively Prohibited",
            13: "Communication Administratively Prohibited"
        },
        11: {
            0: "TTL Expired in Transit",
            1: "Fragment Reassembly Time Exceeded"
        }
    }

    # ################################################################################################################ #
    # IcmpHelperLibrary Private Functions                                                                              #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    # ################################################################################################################ #
    def __sendIcmpEchoRequest(self, host, count=4, timeout=4):
        print("sendIcmpEchoRequest Started...") if self.__DEBUG_IcmpHelperLibrary else 0

        rtt_times = []
        successful_pings = 0
        
        for i in range(count):
            # Build packet
            icmpPacket = IcmpHelperLibrary.IcmpPacket()

            randomIdentifier = (os.getpid() & 0xffff)      # Get as 16 bit number - Limit based on ICMP header standards
                                                           # Some PIDs are larger than 16 bit

            packetIdentifier = randomIdentifier
            packetSequenceNumber = i

            icmpPacket.buildPacket_echoRequest(packetIdentifier, packetSequenceNumber)  # Build ICMP for IP payload
            icmpPacket.setIcmpTarget(host)
            icmpPacket.setTtl(64)  # Default TTL for ping
            
            result, rtt, addr = icmpPacket.sendEchoRequest(timeout)
            
            if result is not None and rtt is not None:
                rtt_times.append(rtt)
                successful_pings += 1

            # Small delay between pings
            if i < count - 1:
                time.sleep(1)

        # Print statistics
        if rtt_times:
            min_rtt = min(rtt_times) * 1000
            max_rtt = max(rtt_times) * 1000
            avg_rtt = sum(rtt_times) / len(rtt_times) * 1000
            packet_loss = ((count - successful_pings) / count) * 100
            
            print(f"\n--- {host} ping statistics ---")
            print(f"{count} packets transmitted, {successful_pings} received, {packet_loss:.1f}% packet loss")
            print(f"rtt min/avg/max = {min_rtt:.0f}/{avg_rtt:.0f}/{max_rtt:.0f} ms")

    def __sendIcmpTraceRoute(self, host, max_hops=30, timeout=4):
        print("sendIcmpTraceRoute Started...") if self.__DEBUG_IcmpHelperLibrary else 0
        
        print(f"traceroute to {host}, {max_hops} hops max")
        
        destination_reached = False
        previous_hop = None
        
        for ttl in range(1, max_hops + 1):
            hop_times = []
            hop_addresses = set()
            hop_types = set()
            
            # Send 3 packets per hop
            for seq in range(3):
                icmpPacket = IcmpHelperLibrary.IcmpPacket()
                packetIdentifier = (os.getpid() & 0xffff)
                
                icmpPacket.buildPacket_echoRequest(packetIdentifier, seq)
                icmpPacket.setIcmpTarget(host)
                icmpPacket.setTtl(ttl)
                
                start_time = time.time()
                result, rtt, addr = icmpPacket.sendEchoRequest(timeout)
                
                if result is not None:
                    if rtt is not None:
                        hop_times.append(rtt * 1000)  # Convert to milliseconds
                    if addr is not None:
                        hop_addresses.add(addr)
                    
                    # Check if we reached destination
                    if result != "TIME_EXCEEDED" and result != "DEST_UNREACHABLE" and result != "OTHER":
                        if hasattr(result, 'isValidResponse') and result.isValidResponse():
                            destination_reached = True
                
                # Small delay between packets
                if seq < 2:
                    time.sleep(0.5)
            
            # Print hop result
            if hop_addresses:
                # Use the first address for display
                display_addr = list(hop_addresses)[0]
                
                if hop_times:
                    min_time = min(hop_times)
                    max_time = max(hop_times)
                    avg_time = sum(hop_times) / len(hop_times)
                    
                    if len(hop_times) == 3:
                        print(f"{ttl:2d}  {display_addr}  {min_time:.0f} ms  {avg_time:.0f} ms  {max_time:.0f} ms")
                    elif len(hop_times) == 2:
                        print(f"{ttl:2d}  {display_addr}  {min_time:.0f} ms  {avg_time:.0f} ms  *")
                    else:
                        print(f"{ttl:2d}  {display_addr}  {hop_times[0]:.0f} ms  *  *")
                else:
                    print(f"{ttl:2d}  {display_addr}  *  *  *")
            else:
                print(f"{ttl:2d}  *  *  *  *")
            
            # Check if we should stop
            if destination_reached:
                break
                
            # Check if we're getting the same hop repeatedly (might indicate we've reached the end)
            current_hop = list(hop_addresses)[0] if hop_addresses else None
            if current_hop and current_hop == previous_hop and ttl > 3:
                # We've been at the same hop for a while, might be the end
                break
            previous_hop = current_hop
            
            # Small delay between hops
            time.sleep(1)

    # ################################################################################################################ #
    # IcmpHelperLibrary Public Functions                                                                               #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    # ################################################################################################################ #
    def sendPing(self, targetHost, count=4, timeout=4):
        print("ping Started...") if self.__DEBUG_IcmpHelperLibrary else 0
        self.__sendIcmpEchoRequest(targetHost, count, timeout)

    def traceRoute(self, targetHost, max_hops=30, timeout=4):
        print("traceRoute Started...") if self.__DEBUG_IcmpHelperLibrary else 0
        self.__sendIcmpTraceRoute(targetHost, max_hops, timeout)

    @staticmethod
    def get_icmp_error_message(icmp_type, icmp_code):
        if icmp_type in IcmpHelperLibrary.__icmp_error_messages:
            if icmp_code in IcmpHelperLibrary.__icmp_error_messages[icmp_type]:
                return IcmpHelperLibrary.__icmp_error_messages[icmp_type][icmp_code]
        return f"Type {icmp_type} Code {icmp_code}"


# #################################################################################################################### #
# main()                                                                                                               #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
# #################################################################################################################### #
def main():
    icmpHelper = IcmpHelperLibrary()

    # Uncomment the desired functionality
    print("=== PING Example ===")
    icmpHelper.sendPing("www.google.com")
    
    print("\n=== TRACEROUTE Example ===")
    icmpHelper.traceRoute("www.google.com")
    
    # Additional test cases
    # icmpHelper.sendPing("gaia.cs.umass.edu")
    # icmpHelper.traceRoute("164.151.129.20")
    # icmpHelper.traceRoute("122.56.99.243")


if __name__ == "__main__":
    main()
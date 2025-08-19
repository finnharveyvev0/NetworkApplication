#!/usr/bin/env python3
# -*- coding: UTF-8 -*-

import argparse
import socket
import os
import sys
import struct
import time
import random
import traceback # useful for exception handling
import threading
# NOTE: Do not import any other modules - the ones above should be sufficient

def setupArgumentParser() -> argparse.Namespace:
        parser = argparse.ArgumentParser(
            description='A collection of Network Applications developed for SCC.203.')
        parser.set_defaults(func=ICMPPing, hostname='lancaster.ac.uk')
        subparsers = parser.add_subparsers(help='sub-command help')
        
        parser_p = subparsers.add_parser('ping', aliases=['p'], help='run ping')
        parser_p.set_defaults(timeout=2, count=10)
        parser_p.add_argument('hostname', type=str, help='host to ping towards')
        parser_p.add_argument('--count', '-c', nargs='?', type=int,
                              help='number of times to ping the host before stopping')
        parser_p.add_argument('--timeout', '-t', nargs='?',
                              type=int,
                              help='maximum timeout before considering request lost')
        parser_p.set_defaults(func=ICMPPing)

        parser_t = subparsers.add_parser('traceroute', aliases=['t'],
                                         help='run traceroute')
        parser_t.set_defaults(timeout=2, protocol='icmp')
        parser_t.add_argument('hostname', type=str, help='host to traceroute towards')
        parser_t.add_argument('--timeout', '-t', nargs='?', type=int,
                              help='maximum timeout before considering request lost')
        parser_t.add_argument('--protocol', '-p', nargs='?', type=str,
                              help='protocol to send request with (UDP/ICMP)')
        parser_t.set_defaults(func=Traceroute)
        
        parser_w = subparsers.add_parser('web', aliases=['w'], help='run web server')
        parser_w.set_defaults(port=8080)
        parser_w.add_argument('--port', '-p', type=int, nargs='?',
                              help='port number to start web server listening on')
        parser_w.set_defaults(func=WebServer)

        parser_x = subparsers.add_parser('proxy', aliases=['x'], help='run proxy')
        parser_x.set_defaults(port=8000)
        parser_x.add_argument('--port', '-p', type=int, nargs='?',
                              help='port number to start web server listening on')
        parser_x.set_defaults(func=Proxy)

        args = parser.parse_args()
        return args


class NetworkApplication:

    def checksum(self, dataToChecksum: bytes) -> int:
        csum = 0
        countTo = (len(dataToChecksum) // 2) * 2
        count = 0

        while count < countTo:
            thisVal = dataToChecksum[count+1] * 256 + dataToChecksum[count]
            csum = csum + thisVal
            csum = csum & 0xffffffff
            count = count + 2

        if countTo < len(dataToChecksum):
            csum = csum + dataToChecksum[len(dataToChecksum) - 1]
            csum = csum & 0xffffffff

        csum = (csum >> 16) + (csum & 0xffff)
        csum = csum + (csum >> 16)
        answer = ~csum
        answer = answer & 0xffff
        answer = answer >> 8 | (answer << 8 & 0xff00)

        answer = socket.htons(answer)

        return answer

    def printOneResult(self, destinationAddress: str, packetLength: int, time: float, seq: int, ttl: int, destinationHostname=''):
        if destinationHostname:
            print("%d bytes from %s (%s): icmp_seq=%d ttl=%d time=%.3f ms" % (packetLength, destinationHostname, destinationAddress, seq, ttl, time))
        else:
            print("%d bytes from %s: icmp_seq=%d ttl=%d time=%.3f ms" % (packetLength, destinationAddress, seq, ttl, time))

    def printAdditionalDetails(self, packetLoss=0.0, minimumDelay=0.0, averageDelay=0.0, maximumDelay=0.0):
        print("%.2f%% packet loss" % (packetLoss))
        if minimumDelay > 0 and averageDelay > 0 and maximumDelay > 0:
            print("rtt min/avg/max = %.2f/%.2f/%.2f ms" % (minimumDelay, averageDelay, maximumDelay))

    def printOneTraceRouteIteration(self, ttl: int, destinationAddress: str, measurements: list, destinationHostname=''):
        latencies = ''
        noResponse = True
        for rtt in measurements:
            if rtt is not None:
                latencies += str(round(rtt, 3))
                latencies += ' ms  '
                noResponse = False
            else:
                latencies += '* ' 

        if noResponse is False:
            print("%d %s (%s) %s" % (ttl, destinationHostname, destinationAddress, latencies))
        else:
            print("%d %s" % (ttl, latencies))

class ICMPPing(NetworkApplication):

    def receiveOnePing(self, icmpSocket, destinationAddress, ID, timeout):
        # 1. Wait for the socket to receive a reply
        # 2. If reply received, record time of receipt, otherwise, handle timeout
        icmpSocket.settimeout(timeout)
        try:
            replyPacket = icmpSocket.recv(4096)
        except socket.timeout:
            print("Socket timeout")
            return -1, -1, -1, -1
        timeRecieved = time.time()
        # 3. Unpack the imcp and ip headers for useful information, including Identifier, TTL, sequence number
        headerType, headerCode, headerChecksum, headerID, headerSeq = struct.unpack("!BBHHH", replyPacket[20:28]) 
        ipVersion, ipType, ipLength, ipID, ipFlag, packetTtl, ipProtocol, ipChecksum, ipSource, ipDestination = struct.unpack("!BBHHHBBHII", replyPacket[:20])
        # 5. Check that the Identifier (ID) matches between the request and reply
        if ID == headerID:
            # 6. Return time of receipt, TTL, packetSize, sequence number
            return timeRecieved, packetTtl, len(replyPacket), headerSeq
        else:
            return -1,-1,-1,-1

    def sendOnePing(self, icmpSocket, destinationAddress, ID):
        # 1. Build ICMP header
        header = struct.pack("!BBHHH", 8, 0, 0, ID, 0)
        # 2. Checksum ICMP packet using given function
        checkSum = self.checksum(header)
        # 3. Insert checksum into packet
        header = struct.pack("!BBHHH", 8, 0, socket.htons(checkSum), ID, 0)
        # 4. Send packet using socket
        icmpSocket.sendto(header, (destinationAddress, 0))
        # 5. Return time of sending
        return time.time()
        

    def doOnePing(self, destinationAddress, packetID, seq_num, timeout):
        # 1. Create ICMP socket
        # 2. Call sendOnePing function
        # 3. Call receiveOnePing function
        # 4. Close ICMP socket
        #using 'with' as automatically closes the socket 
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as pingSocket:
            timeSent = self.sendOnePing(pingSocket, destinationAddress, packetID)
            timeRecieved, packetTtl, packetLength ,headerSeq = self.receiveOnePing(pingSocket, destinationAddress, packetID, timeout)
        # 5. Print out the delay (and other relevant details) using the printOneResult method, below is just an example.
        # Function wants destinationAddress, packet length, time, seq, ttl, and destination hostname
        self.printOneResult(destinationAddress, packetLength, (timeRecieved-timeSent)*1000, headerSeq, packetTtl, socket.gethostbyaddr(destinationAddress)) # Example use of printOneResult - complete as appropriate
        pass

    def __init__(self, args):
        print('Ping to: %s...' % (args.hostname))
        # 1. Look up hostname, resolving it to an IP address
        hostAddress = socket.gethostbyname(args.hostname)
        # 2. Repeat below args.count times
        # 3. Call doOnePing function, approximately every second, below is just an example
        for i in range(args.count):
            self.doOnePing(hostAddress, 0, 0, args.timeout)
            time.sleep(1)

class Traceroute(NetworkApplication):

    def recievePing(self, traceSocket, ID):
        # 1. Wait for the socket to receive a reply
        # 2. If reply received, record time of receipt, otherwise, handle timeout
        try:
            replyPacket, sourceAddressRaw = traceSocket.recvfrom(4096)
            try:
                sourceAddress = socket.gethostbyaddr((sourceAddressRaw)[0])
            except:
                sourceAddress = ["* * *"]
        except socket.timeout:
            print("Socket timeout")
            return None, False, None, None, None, None
        timeRecieved = time.time()
        # 3. Unpack the imcp and ip headers for useful information, including Identifier, TTL, sequence number
        #print("Packet ID: ", ID)
        headerType, headerCode, headerChecksum, headerID, headerSeq = struct.unpack("!BBHHH", replyPacket[20:28]) 
        #print("Header unpack: HEADER TYPE", headerType, " ,", headerCode, " ,",headerChecksum, " HEADERID: ",headerID, " ,",headerSeq)
        ipVersion, ipType, ipLength, ipID, ipFlag, packetTtl, ipProtocol, ipChecksum, ipSource, ipDestination = struct.unpack("!BBHHHBBHII", replyPacket[:20])
        #print("Ip unpack: ",ipVersion, " ,",ipType, " ,",ipLength, " ,",ipID, " ,",ipFlag, " ,",packetTtl, " ,",ipProtocol, " ,",ipChecksum, " ,",ipSource, " ,",ipDestination )
        # 5. Check that the Identifier (ID) matches between the request and reply
        if(headerType == 0):
            if ID == headerID:
                #Packet recieved is an echo reply
                # 6. Return time of receipt, TTL, packetSize, sequence number
                return replyPacket, True, timeRecieved, sourceAddressRaw, sourceAddress, packetTtl
            #elif(protocol == 'udp'):
            #    return True, timeRecieved
            else:
                #print("Error Packet ID and Header ID Mismatch")
                return replyPacket, False, None, sourceAddressRaw, sourceAddress, packetTtl
        elif(headerType == 11):
            #Packet TTL exceeded
            return replyPacket, False, timeRecieved, sourceAddressRaw, sourceAddress, packetTtl
        else:
            #print("Unexpected Header Type returned ", headerType)
            return replyPacket, False, None, sourceAddressRaw, sourceAddress, packetTtl

    def sendPing(self, destinationAddress, protocol, traceSocket, ID, destinationPort,currentPacketTTL):
        if protocol == 'icmp':
        # 1. Build and send ICMP header
            header = struct.pack("!BBHHH", 8, 0, 0, ID, 0)
            checkSum = self.checksum(header)
            header = struct.pack("!BBHHH", 8, 0, socket.htons(checkSum), ID, 0)
            traceSocket.sendto(header, (destinationAddress, 0))
        elif protocol == 'udp':
            #Build and send UDP header 17 protocol, udp length 8
            #hostIP = socket.gethostbyname(socket.gethostname())
            #pseudoHeader = struct.pack("!4s4sBBH", socket.inet_aton(hostIP), socket.inet_aton(destinationAddress), 0, 17, 8)
            #Configures random source port from availible source ports 1025-65535
            sourcePort = random.randrange(1025,65536)
            header = struct.pack("!HHHH", sourcePort, destinationPort, 8, 0)
            #checkSum = self.checksum(pseudoHeader)
            #header = struct.pack("!HHHH", sourcePort, destinationPort, 8, checkSum)
            traceSocket.sendto(header, (destinationAddress, 1))
        return time.time()

    def startTraceRoute(self, destinationAddress, protocol, timeout):
        #create new Socket depending on which protocol is going to be used
        if protocol == 'icmp':
            traceSocket = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        elif protocol == 'udp':
            traceSocket = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
        else:
            print("Protocol Error!")

        traceSocket.settimeout(timeout)
        timeMeasurements = []
        currentPacketTTL = 1
        packetRecieved = False
        destinationPort = 33433
        while currentPacketTTL < 65 and packetRecieved == False:
            #set ttl for packets leaving the socket
            traceSocket.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, currentPacketTTL)
            #Clear time measurements list after each iteration
            timeMeasurements.clear()
            #sendpacket and recieve packet
            for i in range (3):
            #send ping & recieve ping
                timeSent = self.sendPing(destinationAddress, protocol, traceSocket, i, destinationPort+currentPacketTTL,currentPacketTTL)
                packetFromServer ,packetRecieved, timeRecieved, sourceAddressRaw, sourceAddress, recievedTTL = self.recievePing(traceSocket, i)
                if(timeRecieved!=None):
                    timeDelay = (timeRecieved-timeSent)*1000
                    timeMeasurements.append(timeDelay)
                else:
                    timeDelay = None
                    timeMeasurements.append(timeDelay)
                    #paket recieved ttl, use variable for size
                if packetFromServer is not None:
                    self.printOneResult(sourceAddressRaw[0], len(packetFromServer), timeDelay, i, recievedTTL, sourceAddress[0])

                
                
            #Print trace iteration
            self.printOneTraceRouteIteration(recievedTTL, sourceAddressRaw[0], timeMeasurements, sourceAddress[0])
            #Increment packetTTL
            currentPacketTTL += 1
        #closing socket at the end
        traceSocket.close()
        pass

    def __init__(self, args):
        #Variables in args: timeout, protocol, hostname
        print('Traceroute to: %s...' % (args.hostname))
        hostAddress = socket.gethostbyname(args.hostname)
        self.startTraceRoute(hostAddress, args.protocol, args.timeout)

        

class WebServer(NetworkApplication):

    def handleRequest(self, tcpSocket, webAddress):
        # 1. Receive request message from the client on connection socket
        dataRequest = tcpSocket.recv(4096).decode()
        print(dataRequest)
        # 2. Extract the path of the requested object from the message (second part of the HTTP header)
        dataLines = dataRequest.splitlines()
        request = dataLines[0]
        # 3. Read the corresponding file from disk
        # 4. Store in temporary buffer
        request = request.split()
        print(request[1][1:])
        # 3. Read the corresponding file from disk
        # 4. Store in temporary buffer
        try:
            webFile = open(request[1][1:],"r")
            webContents = webFile.readlines()
            serverResponse = f"HTTP/1.1 200 OK\r\nContent-Type : text/html\r\n\r\n{webContents}"
        except FileNotFoundError:
            serverResponse = f"HTTP/1.1 404 Not Found\r\n\r\n404 Not Found\r\n"
        
        
        # 5. Send the correct HTTP response error
        # 6. Send the content of the file to the socket
        tcpSocket.sendall(serverResponse.encode())
        # 7. Close the connection socket
        pass

    def __init__(self, args):
        print('Web Server starting on port: %i...' % (args.port))
        # 1. Create server socket 
        webSocket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # 2. Bind the server socket to server address and server port
        webSocket.bind(("0.0.0.0", args.port))
        # 3. Continuously listen for connections to server socket
        webSocket.listen(1)
        # 4. When a connection is accepted, call handleRequest function, passing new connection socket (see https://docs.python.org/3/library/socket.html#socket.socket.accept)
        try:
            tcpSocket, webAddress = webSocket.accept()
            self.handleRequest(tcpSocket, webAddress) 
        finally:
        # 5. Close server socket
            webSocket.close()
            tcpSocket.close()


class Proxy(NetworkApplication):

    def sendRequest(self, recieverSocket):
        request = recieverSocket.recv(4096).decode()
        #get host name from request
        webAddressName = request.split()
        webAddressName = webAddressName[1]
        startPos = webAddressName.find("://") + 3
        endPos = len(webAddressName)-1
        webAddressName = webAddressName[startPos:endPos]
        #Check if webpage is in cache
        if webAddressName in self.cache:
            recieverSocket.sendall(self.cache[webAddressName])
            return
        #create and bind new socket to requested web page
        tcpSocket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        webAddress = socket.gethostbyname(webAddressName)
        tcpSocket.connect((webAddress, 80))
        #send request to server
        tcpSocket.sendall(request.encode())
        #Recieve data from server
        serverResponse = b""
        while True:
            dataRecieved = tcpSocket.recv(4096)
            if len(dataRecieved) > 0:
                serverResponse += dataRecieved
            else:
                break
            recieverSocket.send(dataRecieved)
        self.cache[webAddressName] = serverResponse
        tcpSocket.close()
        


    def __init__(self, args):
        print('Web Proxy starting on port: %i...' % (args.port))
        self.cache = {}
        self.url = None
        #same init as last time
        proxySocket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        proxySocket.bind(("0.0.0.0", args.port))
        proxySocket.listen(1)
        try:
            recieverSocket, recieverAddress = proxySocket.accept()
            self.sendRequest(recieverSocket)
        finally:
            proxySocket.close()
            recieverSocket.close()

# Do not delete or modify the code below
if __name__ == "__main__":
    args = setupArgumentParser()
    args.func(args)

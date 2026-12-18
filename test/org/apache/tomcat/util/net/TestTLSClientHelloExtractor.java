/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.net.TLSClientHelloExtractor.ExtractorResult;

public class TestTLSClientHelloExtractor {

    @Test
    public void testInputNeedRead01() throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);
        doTestInputNeedRead(testInput);
    }


    @Test(expected=IOException.class)
    public void testInputMalformed01() throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);

        // TLS handshake
        testInput.put((byte) 22);
        // TLS 1.0
        testInput.put((byte) 3);
        testInput.put((byte) 1);
        // Record length 0 (correct, but not legal)
        testInput.put((byte) 0);
        testInput.put((byte) 0);

        doTestInputNeedRead(testInput);
    }


    @Test(expected=IOException.class)
    public void testInputMalformed02() throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);

        // TLS handshake
        testInput.put((byte) 22);
        // TLS 1.0
        testInput.put((byte) 3);
        testInput.put((byte) 1);
        // Record length 4
        testInput.put((byte) 0);
        testInput.put((byte) 4);
        // Type 1 (client hello)
        testInput.put((byte) 1);
        // Client hello size 0 (correct, but not legal)
        testInput.put((byte) 0);
        testInput.put((byte) 0);
        testInput.put((byte) 0);

        doTestInputNeedRead(testInput);
    }


    @Test
    public void testSniHostName() throws IOException {
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(createClientHello("localhost"));
        Assert.assertEquals(ExtractorResult.COMPLETE, extractor.getResult());
        Assert.assertEquals("localhost", extractor.getSNIValue());
    }


    /*
     * RFC 6066 does not permit a trailing period in the SNI host name.
     */
    @Test(expected=IOException.class)
    public void testSniHostNameTrailingPeriod() throws IOException {
        new TLSClientHelloExtractor(createClientHello("localhost."));
    }


    private static ByteBuffer createClientHello(String sniHostName) {
        byte[] name = sniHostName.getBytes(StandardCharsets.UTF_8);
        // Server name extension: list length (2), type (1), name length (2), name
        int sniExtensionDataLength = 5 + name.length;
        // Extension type (2), extension data length (2), extension data
        int extensionsLength = 4 + sniExtensionDataLength;
        // Version (2), random (32), session ID length (1), cipher suites
        // length (2) + one cipher (2), compression methods length (1) + one
        // method (1), extensions length (2), extensions
        int clientHelloLength = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extensionsLength;
        // Handshake type (1), client hello length (3), client hello
        int recordLength = 4 + clientHelloLength;

        ByteBuffer testInput = ByteBuffer.allocate(1024);
        // TLS handshake, TLS 1.0, record length
        testInput.put((byte) 22);
        testInput.put((byte) 3);
        testInput.put((byte) 1);
        testInput.putShort((short) recordLength);
        // Client hello, client hello length
        testInput.put((byte) 1);
        testInput.put((byte) 0);
        testInput.putShort((short) clientHelloLength);
        // TLS 1.2
        testInput.put((byte) 3);
        testInput.put((byte) 3);
        // Random
        testInput.put(new byte[32]);
        // No session ID
        testInput.put((byte) 0);
        // One cipher suite (TLS_RSA_WITH_AES_128_CBC_SHA)
        testInput.putShort((short) 2);
        testInput.putShort((short) 0x002f);
        // One compression method (null)
        testInput.put((byte) 1);
        testInput.put((byte) 0);
        // Extensions
        testInput.putShort((short) extensionsLength);
        // Server name extension
        testInput.putShort((short) 0);
        testInput.putShort((short) sniExtensionDataLength);
        testInput.putShort((short) (3 + name.length));
        testInput.put((byte) 0);
        testInput.putShort((short) name.length);
        testInput.put(name);
        return testInput;
    }


    public void doTestInputMalformed(ByteBuffer input) throws IOException {
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(input);
        // Expect this to fail
        extractor.getResult();
    }


    public void doTestInputNeedRead(ByteBuffer input) throws IOException {
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(input);
        // Expect this to fail
        ExtractorResult result = extractor.getResult();
        Assert.assertEquals(ExtractorResult.NEED_READ, result);
    }
}

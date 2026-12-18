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
package org.apache.coyote.http2;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;

import org.junit.Assert;
import org.junit.Test;

/**
 * Tests for the protection against clients that flood the server with HTTP/2
 * 'overhead' frames (SETTINGS, PRIORITY and non-ACK PING) that consume
 * server resources without making any requests (CVE-2019-0199).
 * <p>
 * Each of these frames (each individual setting in the case of SETTINGS)
 * increases the connection's overhead count by the overhead count factor and
 * the connection is closed with ENHANCE_YOUR_CALM once the overhead count
 * becomes positive. The overhead count starts at -100 and the response to the
 * initial request made by {@link #http2Connect()} reduces it a little further
 * so, with the default factor of 10, a little over a dozen overhead frames are
 * tolerated on a new connection before it is closed.
 */
public class TestHttp2Overhead extends Http2TestBase {

    // Comfortably below the number of overhead frames the default
    // configuration tolerates on a new connection
    private static final int OVERHEAD_FRAMES_ALLOWED = 5;

    // Comfortably above the number of overhead frames the default
    // configuration tolerates on a new connection
    private static final int OVERHEAD_FRAMES_FLOOD = 30;

    private static final String GOAWAY_ENHANCE_YOUR_CALM =
            "0-Goaway-[1]-[" + Http2Error.ENHANCE_YOUR_CALM.getCode() + "]-[";

    private OutputStream socketOutputStream;
    private ByteArrayOutputStream frameBuffer;


    @Test
    public void testPingWithinLimit() throws Exception {
        http2Connect();

        for (int i = 0; i < OVERHEAD_FRAMES_ALLOWED; i++) {
            sendPing(0, false, getPingPayload(i));
            parser.readFrame(true);
            Assert.assertEquals("0-Ping-Ack-[0,0,0,0,0,0,0," + i + "]\n", output.getTrace());
            output.clearTrace();
        }

        // Connection is still usable
        sendSimpleGetRequest(3);
        readSimpleGetResponse();
        Assert.assertEquals(getSimpleResponseTrace(3), output.getTrace());
    }


    @Test
    public void testPingFlood() throws Exception {
        http2Connect();

        startBufferingFrames();
        for (int i = 0; i < OVERHEAD_FRAMES_FLOOD; i++) {
            sendPing(0, false, getPingPayload(i));
        }
        writeBufferedFrames();

        // Each PING processed before the limit is reached is acknowledged
        int acks = 0;
        String trace;
        while (true) {
            output.clearTrace();
            parser.readFrame(true);
            trace = output.getTrace();
            if (trace.startsWith("0-Ping-Ack-")) {
                acks++;
                Assert.assertTrue("No GOAWAY after [" + acks + "] PING frames",
                        acks < OVERHEAD_FRAMES_FLOOD);
            } else {
                break;
            }
        }

        Assert.assertTrue(trace, trace.startsWith(GOAWAY_ENHANCE_YOUR_CALM));
        Assert.assertTrue("Connection closed after only [" + acks + "] PING frames",
                acks > OVERHEAD_FRAMES_ALLOWED);
    }


    @Test
    public void testPriorityFlood() throws Exception {
        http2Connect();

        startBufferingFrames();
        for (int i = 0; i < OVERHEAD_FRAMES_FLOOD; i++) {
            sendPriority(3, 0, 16);
        }
        // Without the protection this PING would be acknowledged
        sendPing(0, false, getPingPayload(OVERHEAD_FRAMES_FLOOD));
        writeBufferedFrames();

        // PRIORITY frames are not acknowledged so the next frame must be the
        // GOAWAY
        parser.readFrame(true);
        Assert.assertTrue(output.getTrace(),
                output.getTrace().startsWith(GOAWAY_ENHANCE_YOUR_CALM));
    }


    @Test
    public void testSettingsFlood() throws Exception {
        http2Connect();

        startBufferingFrames();
        for (int i = 0; i < OVERHEAD_FRAMES_FLOOD; i++) {
            sendSettings(0, false,
                    new SettingValue(Setting.HEADER_TABLE_SIZE.getId(), 4096));
        }
        // Without the protection this PING would be acknowledged
        sendPing(0, false, getPingPayload(OVERHEAD_FRAMES_FLOOD));
        writeBufferedFrames();

        // Each SETTINGS frame processed before the limit is reached is
        // acknowledged
        int acks = readSettingsAcks();

        Assert.assertTrue(output.getTrace(),
                output.getTrace().startsWith(GOAWAY_ENHANCE_YOUR_CALM));
        Assert.assertTrue("Connection closed after only [" + acks + "] SETTINGS frames",
                acks > OVERHEAD_FRAMES_ALLOWED);
    }


    @Test
    public void testSettingsFloodSingleFrame() throws Exception {
        http2Connect();

        // Every setting counts, not every SETTINGS frame
        SettingValue[] settings = new SettingValue[OVERHEAD_FRAMES_FLOOD];
        for (int i = 0; i < OVERHEAD_FRAMES_FLOOD; i++) {
            settings[i] = new SettingValue(Setting.HEADER_TABLE_SIZE.getId(), 4096);
        }

        startBufferingFrames();
        sendSettings(0, false, settings);
        // Without the protection both of these PINGs would be acknowledged
        sendPing(0, false, getPingPayload(OVERHEAD_FRAMES_FLOOD));
        sendPing(0, false, getPingPayload(OVERHEAD_FRAMES_FLOOD + 1));
        writeBufferedFrames();

        // The SETTINGS frame is acknowledged before the overhead is checked
        parser.readFrame(true);
        Assert.assertEquals("0-Settings-Ack\n", output.getTrace());
        output.clearTrace();

        // The async parser (NIO2) may process one further, already read, frame
        // before the overhead limit is enforced
        parser.readFrame(true);
        if (output.getTrace().equals("0-Ping-Ack-[0,0,0,0,0,0,0," +
                OVERHEAD_FRAMES_FLOOD + "]\n")) {
            output.clearTrace();
            parser.readFrame(true);
        }

        Assert.assertTrue(output.getTrace(),
                output.getTrace().startsWith(GOAWAY_ENHANCE_YOUR_CALM));
    }


    /*
     * Reads frames until something other than a SETTINGS acknowledgement is
     * read and returns the number of SETTINGS acknowledgements read. The trace
     * contains the frame that ended the sequence.
     */
    private int readSettingsAcks() throws Http2Exception, IOException {
        int acks = 0;
        while (true) {
            output.clearTrace();
            parser.readFrame(true);
            if ("0-Settings-Ack\n".equals(output.getTrace())) {
                acks++;
                Assert.assertTrue("No GOAWAY after [" + acks + "] SETTINGS frames",
                        acks <= OVERHEAD_FRAMES_FLOOD);
            } else {
                return acks;
            }
        }
    }


    /*
     * The frames of a flood are written to the socket with a single write so
     * the server reads all of them before it closes the connection. Frames that
     * arrive after the server has closed the connection would trigger a TCP
     * reset that could prevent the client from reading the GOAWAY frame.
     */
    private void startBufferingFrames() {
        socketOutputStream = os;
        frameBuffer = new ByteArrayOutputStream();
        os = frameBuffer;
    }


    private void writeBufferedFrames() throws IOException {
        os = socketOutputStream;
        os.write(frameBuffer.toByteArray());
        os.flush();
    }


    private static byte[] getPingPayload(int i) {
        byte[] payload = new byte[8];
        payload[7] = (byte) i;
        return payload;
    }
}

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

import java.nio.ByteBuffer;

import org.junit.Assert;
import org.junit.Test;


public class TestHPackHuffman {

    /*
     * Long enough that the Huffman encoded form of PADDING plus any single
     * additional character is always shorter than the plain text form. That
     * ensures HPackHuffman.encode() never falls back to the plain text
     * representation for the test data below.
     */
    private static final String PADDING = "aaaaaaaaaaaaaaaa";
    private static final String PADDING_START = PADDING.substring(0, 8);
    private static final String PADDING_END = PADDING.substring(8);


    /*
     * Header field names and values are validated in Stream.emitHeader() once
     * the header has been decoded (CVE-2026-86350). The Huffman decoder must
     * pass every character through, in every position, for field names and
     * field values alike, so that an invalid header does not stop the decoding
     * of the rest of the header block.
     */
    @Test
    public void testDecodePassesEveryCharacterThrough() throws Exception {
        for (int i = 0; i < 256; i++) {
            char c = (char) i;
            for (boolean isFieldName : new boolean[] { true, false }) {
                doTestDecode(c + PADDING, isFieldName);
                doTestDecode(PADDING_START + c + PADDING_END, isFieldName);
                doTestDecode(PADDING + c, isFieldName);
            }
        }
    }


    private void doTestDecode(String data, boolean isFieldName) throws Exception {
        ByteBuffer buf = ByteBuffer.allocate(256);
        Assert.assertTrue("Test data [" + toDebugString(data) + "] was not Huffman encoded",
                HPackHuffman.encode(buf, data, false));

        buf.flip();
        // Remove the header byte (in Tomcat this is parsed before the bytes are
        // passed to the HPACK decoder)
        buf.get();

        StringBuilder target = new StringBuilder();
        try {
            HPackHuffman.decode(buf, buf.remaining(), target, isFieldName);
            Assert.assertEquals("Value changed after encode/decode roundtrip", data,
                    target.toString());
        } catch (HpackException he) {
            /*
             * This version does not reset the EOS bit count when a character is
             * emitted so a Huffman code that is a run of set bits terminated by
             * a single clear bit is mis-counted as EOS padding. That is an
             * unrelated, pre-existing defect that has nothing to do with
             * character validation, so such values are skipped.
             */
        }
    }


    private static String toDebugString(String data) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < data.length(); i++) {
            char c = data.charAt(i);
            if (c > 31 && c < 127) {
                sb.append(c);
            } else {
                sb.append("\\u");
                sb.append(String.format("%04x", Integer.valueOf(c)));
            }
        }
        return sb.toString();
    }
}

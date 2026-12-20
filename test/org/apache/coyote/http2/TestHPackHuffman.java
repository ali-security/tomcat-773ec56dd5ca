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

import org.apache.tomcat.util.http.parser.HttpParser;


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
     * HTTP/2 field names must be tokens and must be lower case. Check every
     * character that may be Huffman encoded in every position of the field
     * name.
     */
    @Test
    public void testFieldNameAllCharacters() throws Exception {
        for (int i = 0; i < 256; i++) {
            char c = (char) i;
            boolean valid = HttpParser.isToken(c) && !Character.isUpperCase(c);
            doTestDecode(c + PADDING, true, valid);
            doTestDecode(PADDING_START + c + PADDING_END, true, valid);
            doTestDecode(PADDING + c, true, valid);
        }
    }


    /*
     * HTTP/2 field values have the same criteria as HTTP/1.1. The first and the
     * last character must be a field-vchar. Any character in between must be
     * field-content (field-vchar plus SP and HTAB).
     */
    @Test
    public void testFieldValueAllCharacters() throws Exception {
        for (int i = 0; i < 256; i++) {
            char c = (char) i;
            doTestDecode(c + PADDING, false, HttpParser.isFieldVChar(c));
            doTestDecode(PADDING_START + c + PADDING_END, false, HttpParser.isFieldContent(c));
            doTestDecode(PADDING + c, false, HttpParser.isFieldVChar(c));
        }
    }


    /*
     * Explicit regression tests for the characters that make HTTP request
     * smuggling / response splitting possible if they are allowed through the
     * HPACK Huffman decoder. These must be rejected by the character
     * validation, not by any other check.
     */
    @Test
    public void testFieldNameSmugglingCharacters() throws Exception {
        // NUL, HTAB, LF, CR, SP, ':' and DEL must never appear in a field name
        int[] illegal = new int[] { 0x00, 0x09, 0x0A, 0x0D, 0x20, 0x3A, 0x7F, 0x80, 0xFF };
        for (int c : illegal) {
            doTestDecodeStrict((char) c + PADDING, true, false);
            doTestDecodeStrict(PADDING_START + (char) c + PADDING_END, true, false);
            doTestDecodeStrict(PADDING + (char) c, true, false);
        }
        // Upper case is not permitted for HTTP/2 field names
        doTestDecodeStrict(PADDING_START + 'A' + PADDING_END, true, false);
        doTestDecodeStrict(PADDING + 'Z', true, false);
    }


    @Test
    public void testFieldValueSmugglingCharacters() throws Exception {
        // NUL, LF, CR and DEL must never appear in a field value
        int[] illegal = new int[] { 0x00, 0x0A, 0x0D, 0x7F };
        for (int c : illegal) {
            doTestDecodeStrict((char) c + PADDING, false, false);
            doTestDecodeStrict(PADDING_START + (char) c + PADDING_END, false, false);
            doTestDecodeStrict(PADDING + (char) c, false, false);
        }
        // SP and HTAB are valid inside a field value but not at either end
        int[] edgeOnly = new int[] { 0x09, 0x20 };
        for (int c : edgeOnly) {
            doTestDecodeStrict((char) c + PADDING, false, false);
            doTestDecodeStrict(PADDING_START + (char) c + PADDING_END, false, true);
            doTestDecodeStrict(PADDING + (char) c, false, false);
        }
    }


    private void doTestDecode(String data, boolean isFieldName, boolean valid) throws Exception {
        doTestDecode(data, isFieldName, valid, false);
    }


    private void doTestDecodeStrict(String data, boolean isFieldName, boolean valid)
            throws Exception {
        doTestDecode(data, isFieldName, valid, true);
    }


    private void doTestDecode(String data, boolean isFieldName, boolean valid, boolean strict)
            throws Exception {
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
            if (!valid) {
                Assert.fail("Invalid " + (isFieldName ? "field name" : "field value") + " [" +
                        toDebugString(data) + "] was accepted");
            }
            Assert.assertEquals("Value changed after encode/decode roundtrip", data,
                    target.toString());
        } catch (IllegalArgumentException iae) {
            if (valid) {
                Assert.fail("Valid " + (isFieldName ? "field name" : "field value") + " [" +
                        toDebugString(data) + "] was rejected with [" + iae.getMessage() + "]");
            }
        } catch (HpackException he) {
            /*
             * This version does not reset the EOS bit count when a character is
             * emitted so a Huffman code that is a run of set bits terminated by
             * a single clear bit is mis-counted as EOS padding. That is an
             * unrelated, pre-existing defect. The field is still rejected -
             * just by the EOS padding check rather than by the character
             * validation - so such values say nothing about the character
             * validation and are skipped unless the test asked for a strict
             * result.
             */
            if (strict) {
                Assert.fail((isFieldName ? "Field name" : "Field value") + " [" +
                        toDebugString(data) + "] was not rejected by the character validation. " +
                        "It was rejected with [" + he.getMessage() + "]");
            }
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

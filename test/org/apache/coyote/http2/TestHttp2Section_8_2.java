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
import java.util.ArrayList;
import java.util.List;

import org.junit.Assert;
import org.junit.Test;

/**
 * Unit tests for Section 8.2 of
 * <a href="https://tools.ietf.org/html/rfc7540">RFC 7540</a>.
 * <br>
 * HTTP/2 header field names must be tokens and must be lower case. HTTP/2
 * header field values have the same syntax requirements as HTTP/1.1. A request
 * that does not meet those requirements must be rejected with a stream error of
 * type PROTOCOL_ERROR rather than being passed to the application where it
 * could be used to smuggle a request or to split a response.
 * <p>
 * Character by character coverage of the validation is provided by the much
 * faster unit tests in {@link TestHpack} (field names and values that are not
 * Huffman encoded) and {@link TestHPackHuffman} (field names and values that are
 * Huffman encoded). The tests below use a live connection to confirm that the
 * validation is wired up to the connector and that the failure is reported as a
 * stream error.
 */
public class TestHttp2Section_8_2 extends Http2TestBase {

    // The HPACK encoder only uses Huffman encoding for strings longer than five
    // characters so each vector below is tested in a long (Huffman) and a short
    // (literal) form.
    private static final char CR = (char) 13;
    private static final char LF = (char) 10;
    private static final char NUL = (char) 0;
    private static final char DEL = (char) 127;


    /*
     * Control tests. These must be accepted or the tests below could pass for
     * the wrong reason.
     */
    @Test
    public void testValidFieldNameAndValue() throws Exception {
        doTestFieldNameAndValue("x-test-header", "x-test-value", true);
    }


    @Test
    public void testValidFieldNameAndValueShort() throws Exception {
        doTestFieldNameAndValue("x-t", "x-v", true);
    }


    /*
     * SP and HTAB are valid in the middle of a field value.
     */
    @Test
    public void testFieldValueEmbeddedSpace() throws Exception {
        doTestFieldNameAndValue("x-test-header", "x-test value", true);
    }


    /*
     * Field names must be lower case. Prior to the fix for this issue the upper
     * case field name was detected in Stream.emitHeader() which reported it as
     * an HpackException, i.e. as a connection error rather than a stream error.
     */
    @Test
    public void testUpperCaseFieldName() throws Exception {
        doTestFieldNameAndValue("X-Test-Header", "x-test-value", false);
    }


    @Test
    public void testUpperCaseFieldNameShort() throws Exception {
        doTestFieldNameAndValue("X-t", "x-v", false);
    }


    /*
     * Field names must be tokens. A field name containing a space, a colon, a
     * CR or a LF can be used to smuggle an additional field - or an additional
     * request - past any front end that only inspects the HTTP/1.1 form of the
     * message.
     */
    @Test
    public void testFieldNameWithSpace() throws Exception {
        doTestFieldNameAndValue("x-test header", "x-test-value", false);
    }


    @Test
    public void testFieldNameWithSpaceShort() throws Exception {
        doTestFieldNameAndValue("x t", "x-v", false);
    }


    @Test
    public void testFieldNameWithColon() throws Exception {
        doTestFieldNameAndValue("x-test:header", "x-test-value", false);
    }


    @Test
    public void testFieldNameWithCrLf() throws Exception {
        doTestFieldNameAndValue("x-test" + CR + LF + "x-smuggled: smuggled", "x-test-value", false);
    }


    @Test
    public void testFieldNameWithCrLfShort() throws Exception {
        doTestFieldNameAndValue("x" + CR + LF, "x-v", false);
    }


    /*
     * Field values must start and end with a field-vchar and every character in
     * between must be a field-vchar, SP or HTAB.
     */
    @Test
    public void testFieldValueWithCrLf() throws Exception {
        doTestFieldNameAndValue("x-test-header", "x-test" + CR + LF + "x-smuggled: smuggled", false);
    }


    @Test
    public void testFieldValueWithCrLfShort() throws Exception {
        doTestFieldNameAndValue("x-t", "a" + CR + LF + "b", false);
    }


    @Test
    public void testFieldValueWithNul() throws Exception {
        doTestFieldNameAndValue("x-test-header", "x-test" + NUL + "value", false);
    }


    @Test
    public void testFieldValueWithDel() throws Exception {
        doTestFieldNameAndValue("x-test-header", "x-test" + DEL + "value", false);
    }


    @Test
    public void testFieldValueLeadingSpace() throws Exception {
        doTestFieldNameAndValue("x-test-header", " x-test-value", false);
    }


    @Test
    public void testFieldValueTrailingSpace() throws Exception {
        doTestFieldNameAndValue("x-test-header", "x-test-value ", false);
    }


    private void doTestFieldNameAndValue(String fieldName, String fieldValue, boolean valid)
            throws Exception {
        http2Connect();

        List<Header> headers = new ArrayList<>(5);
        headers.add(new Header(":method", "GET"));
        headers.add(new Header(":scheme", "http"));
        headers.add(new Header(":path", "/simple"));
        headers.add(new Header(":authority", "localhost:" + getPort()));
        headers.add(new Header(fieldName, fieldValue));

        byte[] headersFrameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(256);

        // Http2TestBase.buildGetRequest() deliberately does not force the field
        // names to lower case so invalid field names reach the server as sent.
        buildGetRequest(headersFrameHeader, headersPayload, null, headers, 3);

        writeFrame(headersFrameHeader, headersPayload);

        parser.readFrame(true);

        String trace = output.getTrace();
        if (valid) {
            Assert.assertTrue(trace, trace.contains("3-Header-[:status]-[200]"));
        } else {
            Assert.assertEquals("3-RST-[1]" + LF, trace);
        }
    }
}

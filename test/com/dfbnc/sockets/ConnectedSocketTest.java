package com.dfbnc.sockets;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** Tests line handling, using a plain socket over loopback. */
class ConnectedSocketTest {
    private final BlockingQueue<String> lines = new LinkedBlockingQueue<>();
    private SocketChannel client;
    private ConnectedSocket server;

    @BeforeEach
    void connect() throws Exception {
        try (ServerSocketChannel listener = ServerSocketChannel.open()) {
            listener.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
            client = SocketChannel.open(listener.getLocalAddress());
            server = new ConnectedSocket(listener.accept(), "Test", null) {
                @Override
                public void processLine(final String line) {
                    lines.add(line);
                }
            };
        }
    }

    @AfterEach
    void disconnect() throws Exception {
        client.close();
        server.closeSocket("Test finished.");
    }

    @Test
    void processesLongLines() throws Exception {
        final String longLine = repeat('a', 9000);
        final String longest = repeat('b', SocketWrapper.MAX_LINE_LENGTH);

        send("first\r\n" + longLine + "\r\n" + longest + "\r\nlast\r\n");

        assertLine("first");
        assertLine(longLine);
        assertLine(longest);
        assertLine("last");
    }

    @Test
    void discardsLinesThatAreTooLong() throws Exception {
        send("first\r\n" + repeat('a', SocketWrapper.MAX_LINE_LENGTH + 1) + "\r\nsecond\r\n");
        send(repeat('b', SocketWrapper.MAX_LINE_LENGTH * 3) + "\r\nlast\r\n");

        assertLine("first");
        assertLine("second");
        assertLine("last");
    }

    private void send(final String text) throws IOException {
        final ByteBuffer data = ByteBuffer.wrap(text.getBytes(StandardCharsets.UTF_8));
        while (data.hasRemaining()) {
            client.write(data);
        }
    }

    private void assertLine(final String expected) throws InterruptedException {
        assertEquals(expected, lines.poll(5, TimeUnit.SECONDS));
    }

    private static String repeat(final char c, final int count) {
        final char[] chars = new char[count];
        Arrays.fill(chars, c);
        return new String(chars);
    }
}

package com.dfbnc.sockets.secure;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.util.Arrays;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import com.dfbnc.sockets.ConnectedSocket;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static com.dfbnc.sockets.secure.TlsTestClient.join;
import static org.junit.jupiter.api.Assertions.assertEquals;

/** Tests a whole secure socket, including the selector, over loopback. */
class SecureSocketTest {
    @ParameterizedTest
    @ValueSource(strings = {"TLSv1.2", "TLSv1.3"})
    void processesLinesSentWithFinished(final String protocol) throws Exception {
        checkLines(protocol, false);
    }

    /**
     * Output that is waiting during the handshake means that writes are what
     * read the client's packets. Whether a given packet is read that way is
     * down to timing, so this needs a few attempts.
     */
    @ParameterizedTest
    @ValueSource(strings = {"TLSv1.2", "TLSv1.3"})
    void processesLinesSentWithFinishedWhileWriting(final String protocol) throws Exception {
        for (int i = 0; i < 50; i++) {
            checkLines(protocol, true);
        }
    }

    private void checkLines(final String protocol, final boolean writeDuringHandshake) throws Exception {
        final SSLContextManager contextManager = new SSLContextManager(null, null, null);
        contextManager.setSSLContext(TlsTestClient.getServerContext());

        try (ServerSocketChannel listener = ServerSocketChannel.open()) {
            listener.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
            try (SocketChannel channel = SocketChannel.open(listener.getLocalAddress())) {
                final TestSocket server = new TestSocket(listener.accept(), contextManager);
                try {
                    if (writeDuringHandshake) {
                        server.sendLine("NOTICE :hello");
                    }

                    final TlsTestClient client = new TlsTestClient(protocol);
                    client.setMaximumPacketSize(64);
                    byte[] packet = client.handle(new byte[0]);
                    while (!client.isHandshakeDone()) {
                        channel.write(ByteBuffer.wrap(packet));
                        final ByteBuffer reply = ByteBuffer.allocate(65536);
                        channel.read(reply);
                        packet = client.handle(Arrays.copyOf(reply.array(), reply.position()));
                    }
                    channel.write(ByteBuffer.wrap(join(packet, client.record("NICK t\r\n"), client.record("USER t\r\n"))));

                    assertEquals("NICK t", server.lines.poll(5, TimeUnit.SECONDS));
                    assertEquals("USER t", server.lines.poll(5, TimeUnit.SECONDS));
                } finally {
                    server.closeSocket("Test finished.");
                }
            }
        }
    }

    private static class TestSocket extends ConnectedSocket {
        private final BlockingQueue<String> lines = new LinkedBlockingQueue<>();

        TestSocket(final SocketChannel channel, final SSLContextManager contextManager) throws Exception {
            super(channel, "Test", contextManager);
        }

        @Override
        public void processLine(final String line) {
            lines.add(line);
        }
    }
}

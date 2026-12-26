package app.teamy.mover;

public final class MoverApiTest {
    public static void main(String[] args) {
        String token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        String[] parsed = MoverApi.parseConnectionString(
                "teamy-mover:v1 https://desktop.tailnet.ts.net:8444 " + token);
        assertEquals("https://desktop.tailnet.ts.net:8444", parsed[0], "origin");
        assertEquals(token, parsed[1], "token");

        assertThrows(() -> MoverApi.parseConnectionString("teamy-git:v1 https://desktop.tailnet.ts.net:8444 " + token));
        assertThrows(() -> MoverApi.validateOrigin("http://desktop.tailnet.ts.net:8444"));
        assertThrows(() -> MoverApi.validateOrigin("https://example.com:8444"));
        assertThrows(() -> MoverApi.validateOrigin("https://desktop.tailnet.ts.net/path"));

        assertEquals("meta%20export%2B1.zip", MoverApi.percentEncode("meta export+1.zip"), "percentEncode");
        assertEquals("1.50 MiB", MoverApi.formatBytes(1572864L), "formatBytes MiB");
        assertEquals("512 B", MoverApi.formatBytes(512L), "formatBytes B");
        System.out.println("MoverApiTest passed.");
    }

    private static void assertEquals(String expected, String actual, String label) {
        if (!expected.equals(actual)) {
            throw new AssertionError(label + ": expected <" + expected + "> but got <" + actual + ">");
        }
    }

    private static void assertThrows(Runnable action) {
        try {
            action.run();
        } catch (IllegalArgumentException expected) {
            return;
        }
        throw new AssertionError("Expected IllegalArgumentException");
    }
}

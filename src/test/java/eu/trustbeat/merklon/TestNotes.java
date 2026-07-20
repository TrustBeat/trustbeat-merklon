package eu.trustbeat.merklon;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.util.Base64;
import java.util.HexFormat;

/**
 * Builds genuinely signed merklon checkpoint notes for tests, using JDK Ed25519 and
 * the c2sp.org signed-note wire format (merklon SPEC.md §3):
 *
 * <pre>
 *   &lt;origin&gt;\n&lt;treeSize&gt;\n&lt;base64 rootHash&gt;\n\n— &lt;origin&gt; &lt;base64(keyId(4) || sig(64))&gt;\n
 * </pre>
 *
 * The signature covers the note body (through the newline after the root hash); the
 * key ID is SHA-256(keyName || 0x0A || 0x01 || publicKey)[0:4]. Tests verify these
 * notes through the real merklon-java facade, so this helper doubles as an
 * independent check of the wire format.
 */
final class TestNotes {

    final KeyPair keyPair;
    final byte[] rawPublicKey; // 32 bytes
    final String publicKeyHex;

    TestNotes() {
        try {
            keyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (Exception e) {
            throw new AssertionError(e);
        }
        // Ed25519 SubjectPublicKeyInfo DER is 44 bytes; the raw key is the last 32
        byte[] spki = keyPair.getPublic().getEncoded();
        rawPublicKey = new byte[32];
        System.arraycopy(spki, spki.length - 32, rawPublicKey, 0, 32);
        publicKeyHex = HexFormat.of().formatHex(rawPublicKey);
    }

    /** A signed checkpoint note for (origin, treeSize, rootHash). */
    String note(String origin, long treeSize, byte[] rootHash) {
        try {
            String body = origin + "\n" + treeSize + "\n"
                + Base64.getEncoder().encodeToString(rootHash) + "\n";

            Signature signer = Signature.getInstance("Ed25519");
            signer.initSign(keyPair.getPrivate());
            signer.update(body.getBytes(StandardCharsets.UTF_8));
            byte[] sig = signer.sign();

            ByteArrayOutputStream sigLine = new ByteArrayOutputStream();
            sigLine.write(keyId(origin));
            sigLine.write(sig);

            return body + "\n— " + origin + " "
                + Base64.getEncoder().encodeToString(sigLine.toByteArray()) + "\n";
        } catch (IOException | java.security.GeneralSecurityException e) {
            throw new AssertionError(e);
        }
    }

    /** A deterministic fake 32-byte root, distinct per seed. */
    static byte[] root(int seed) {
        try {
            return MessageDigest.getInstance("SHA-256")
                .digest(("root-" + seed).getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    /** c2sp signed-note key ID: SHA-256(keyName || 0x0A || 0x01 || publicKey)[0:4]. */
    private byte[] keyId(String keyName) throws IOException, java.security.GeneralSecurityException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        buf.write(keyName.getBytes(StandardCharsets.UTF_8));
        buf.write(0x0A);
        buf.write(0x01);
        buf.write(rawPublicKey);
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(buf.toByteArray());
        byte[] id = new byte[4];
        System.arraycopy(digest, 0, id, 0, 4);
        return id;
    }
}

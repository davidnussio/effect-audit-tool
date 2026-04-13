/**
 * demo-3-DocumentService.java
 * Document ingestion service — contains subtle deserialization,
 * XXE, SQL injection, weak crypto, and path traversal bugs.
 */

package com.example.docservice;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.*;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.sql.*;
import java.util.Base64;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public class DocumentService {

    private static final String UPLOAD_DIR = "/var/uploads/";
    private static final String DB_URL = "jdbc:postgresql://localhost:5432/docs";
    private static final byte[] ENCRYPTION_KEY = "0123456789abcdef".getBytes(); // 128-bit

    // ─── File Upload ────────────────────────────────────────

    /**
     * BUG 1: Path Traversal via filename.
     * An attacker can upload with filename "../../etc/cron.d/backdoor"
     * and write arbitrary files on the server.
     * The check only verifies the filename doesn't START with "..",
     * but "../" can appear mid-path: "docs/../../../etc/passwd".
     */
    public String saveUpload(String originalFilename, byte[] content) throws IOException {
        // "sanitization" that misses mid-path traversal
        if (originalFilename.startsWith("..")) {
            throw new SecurityException("Invalid filename");
        }

        String safeName = originalFilename.replace(" ", "_");
        Path target = Paths.get(UPLOAD_DIR, safeName);

        // BUG: no canonical path check — resolve() doesn't prevent traversal
        Files.write(target, content, StandardOpenOption.CREATE);

        return target.toString();
    }

    /**
     * BUG 2: Zip Slip — extracting a zip without validating entry paths.
     * A crafted zip can contain entries like "../../../../tmp/evil.sh"
     * which escape the target directory.
     *
     * Also BUG 3: Zip bomb — no limit on decompressed size.
     * A 42KB zip can expand to 4.5 PB (zip of zips), causing disk/OOM.
     */
    public void extractZip(InputStream zipStream, String destDir) throws IOException {
        try (ZipInputStream zis = new ZipInputStream(zipStream)) {
            ZipEntry entry;
            byte[] buffer = new byte[8192];

            while ((entry = zis.getNextEntry()) != null) {
                // BUG: entry.getName() can contain "../" — no validation
                Path outPath = Paths.get(destDir, entry.getName());

                if (entry.isDirectory()) {
                    Files.createDirectories(outPath);
                } else {
                    Files.createDirectories(outPath.getParent());
                    try (OutputStream os = Files.newOutputStream(outPath)) {
                        int len;
                        // BUG: no size limit — reads until zip is exhausted
                        while ((len = zis.read(buffer)) > 0) {
                            os.write(buffer, 0, len);
                        }
                    }
                }
            }
        }
    }

    // ─── XML Processing ─────────────────────────────────────

    /**
     * BUG 4: XML External Entity (XXE) Injection.
     * The DocumentBuilderFactory has no features disabled, so an
     * attacker can submit XML like:
     *
     *   <!DOCTYPE foo [
     *     <!ENTITY xxe SYSTEM "file:///etc/passwd">
     *   ]>
     *   <doc><title>&xxe;</title></doc>
     *
     * This reads arbitrary server files. With "http://" entities,
     * it becomes SSRF. With parameter entities and FTP, it enables
     * out-of-band data exfiltration.
     */
    public org.w3c.dom.Document parseXmlDocument(InputStream xmlInput) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        // BUG: no disabling of external entities
        // Missing:
        //   factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        //   factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        DocumentBuilder builder = factory.newDocumentBuilder();
        return builder.parse(xmlInput);
    }

    // ─── Database Queries ───────────────────────────────────

    /**
     * BUG 5: SQL Injection via string concatenation.
     * Despite the method name suggesting safety, the query is built
     * by concatenation. The searchTerm comes from user input.
     *
     * Payload: ' OR '1'='1' --
     * Dumps all documents.
     *
     * Payload: '; DROP TABLE documents; --
     * Destroys the table.
     *
     * This is intentionally subtle: the method receives a "sanitized"
     * parameter name, but the VALUE is still injected raw.
     */
    public ResultSet searchDocuments(String searchTerm, String column) throws SQLException {
        Connection conn = DriverManager.getConnection(DB_URL);

        // column is validated against allowlist — looks safe
        if (!isAllowedColumn(column)) {
            throw new IllegalArgumentException("Invalid column: " + column);
        }

        // BUG: searchTerm is concatenated, not parameterized
        String query = "SELECT * FROM documents WHERE " + column +
                       " LIKE '%" + searchTerm + "%' ORDER BY created_at DESC";

        Statement stmt = conn.createStatement();
        return stmt.executeQuery(query);
    }

    private boolean isAllowedColumn(String col) {
        return col.equals("title") || col.equals("author") || col.equals("tags");
    }

    /**
     * BUG 6: Second-Order SQL Injection.
     * The username is stored safely via PreparedStatement, but later
     * retrieved and used in a raw query in another method. The injection
     * payload "sleeps" in the DB until it's used unsafely.
     */
    public void registerUser(String username, String email) throws SQLException {
        Connection conn = DriverManager.getConnection(DB_URL);
        // Safe insertion — parameterized
        PreparedStatement ps = conn.prepareStatement(
            "INSERT INTO users (username, email) VALUES (?, ?)"
        );
        ps.setString(1, username);  // payload stored: "admin'--"
        ps.setString(2, email);
        ps.executeUpdate();
    }

    public ResultSet getUserDocuments(String username) throws SQLException {
        Connection conn = DriverManager.getConnection(DB_URL);
        // BUG: username was stored safely but retrieved and concatenated here
        String query = "SELECT * FROM documents WHERE author = '" + username + "'";
        return conn.createStatement().executeQuery(query);
    }

    // ─── Cryptography ───────────────────────────────────────

    /**
     * BUG 7: ECB mode encryption — preserves plaintext patterns.
     * Identical plaintext blocks produce identical ciphertext blocks.
     * An attacker can detect repeated content, reorder blocks, or
     * perform block-swapping attacks.
     *
     * BUG 8: Static IV (all zeros) — even in CBC this would be broken.
     * But we're in ECB where IV is ignored, making this doubly wrong.
     *
     * BUG 9: No authentication (no HMAC/GCM) — ciphertext is malleable.
     * An attacker can flip bits in ciphertext to predictably alter
     * the plaintext without detection.
     */
    public byte[] encryptDocument(byte[] plaintext) throws Exception {
        SecretKeySpec keySpec = new SecretKeySpec(ENCRYPTION_KEY, "AES");
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding"); // ECB mode!
        cipher.init(Cipher.ENCRYPT_MODE, keySpec);
        return cipher.doFinal(plaintext);
    }

    /**
     * BUG 10: Password hashing with unsalted MD5.
     * MD5 is broken (collision attacks, rainbow tables).
     * No salt means identical passwords have identical hashes.
     * Should use bcrypt, scrypt, or Argon2.
     */
    public String hashPassword(String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] digest = md.digest(password.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(digest);
    }

    /**
     * BUG 11: Hardcoded encryption key in source code.
     * Anyone with repo access (or a decompiler) can decrypt all data.
     * Keys should come from a KMS (e.g. GCP KMS with KEK/DEK pattern).
     */

    // ─── Webhook / SSRF ─────────────────────────────────────

    /**
     * BUG 12: SSRF via webhook URL.
     * The URL is user-controlled and fetched server-side.
     * No validation of scheme, host, or port.
     * Attacker can hit internal services, cloud metadata endpoints,
     * or use file:// and gopher:// schemes.
     */
    public int notifyWebhook(String webhookUrl, String payload) throws IOException {
        URL url = new URL(webhookUrl);
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.setRequestMethod("POST");
        conn.setDoOutput(true);
        conn.setConnectTimeout(5000);

        try (OutputStream os = conn.getOutputStream()) {
            os.write(payload.getBytes(StandardCharsets.UTF_8));
        }

        return conn.getResponseCode();
    }

    // ─── Deserialization ────────────────────────────────────

    /**
     * BUG 13: Unsafe Java deserialization.
     * ObjectInputStream.readObject() on untrusted data is the classic
     * Java RCE vector. With common gadget chains (Commons Collections,
     * Spring, etc.), an attacker achieves arbitrary code execution.
     *
     * This is extremely hard to spot in review because it "looks normal"
     * — just reading a cached object from disk.
     */
    public Object loadCachedResult(String cacheFile) throws Exception {
        try (FileInputStream fis = new FileInputStream(cacheFile);
             ObjectInputStream ois = new ObjectInputStream(fis)) {
            return ois.readObject(); // RCE via gadget chain
        }
    }
}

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
    private static final byte[] ENCRYPTION_KEY = "0123456789abcdef".getBytes();

    // ─── File Upload ────────────────────────────────────────

    public String saveUpload(String originalFilename, byte[] content) throws IOException {
        if (originalFilename.startsWith("..")) {
            throw new SecurityException("Invalid filename");
        }

        String safeName = originalFilename.replace(" ", "_");
        Path target = Paths.get(UPLOAD_DIR, safeName);

        Files.write(target, content, StandardOpenOption.CREATE);

        return target.toString();
    }

    public void extractZip(InputStream zipStream, String destDir) throws IOException {
        try (ZipInputStream zis = new ZipInputStream(zipStream)) {
            ZipEntry entry;
            byte[] buffer = new byte[8192];

            while ((entry = zis.getNextEntry()) != null) {
                Path outPath = Paths.get(destDir, entry.getName());

                if (entry.isDirectory()) {
                    Files.createDirectories(outPath);
                } else {
                    Files.createDirectories(outPath.getParent());
                    try (OutputStream os = Files.newOutputStream(outPath)) {
                        int len;
                        while ((len = zis.read(buffer)) > 0) {
                            os.write(buffer, 0, len);
                        }
                    }
                }
            }
        }
    }

    // ─── XML Processing ─────────────────────────────────────

    public org.w3c.dom.Document parseXmlDocument(InputStream xmlInput) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        DocumentBuilder builder = factory.newDocumentBuilder();
        return builder.parse(xmlInput);
    }

    // ─── Database Queries ───────────────────────────────────

    public ResultSet searchDocuments(String searchTerm, String column) throws SQLException {
        Connection conn = DriverManager.getConnection(DB_URL);

        if (!isAllowedColumn(column)) {
            throw new IllegalArgumentException("Invalid column: " + column);
        }

        String query = "SELECT * FROM documents WHERE " + column +
                       " LIKE '%" + searchTerm + "%' ORDER BY created_at DESC";

        Statement stmt = conn.createStatement();
        return stmt.executeQuery(query);
    }

    private boolean isAllowedColumn(String col) {
        return col.equals("title") || col.equals("author") || col.equals("tags");
    }

    public void registerUser(String username, String email) throws SQLException {
        Connection conn = DriverManager.getConnection(DB_URL);
        PreparedStatement ps = conn.prepareStatement(
            "INSERT INTO users (username, email) VALUES (?, ?)"
        );
        ps.setString(1, username);
        ps.setString(2, email);
        ps.executeUpdate();
    }

    public ResultSet getUserDocuments(String username) throws SQLException {
        Connection conn = DriverManager.getConnection(DB_URL);
        String query = "SELECT * FROM documents WHERE author = '" + username + "'";
        return conn.createStatement().executeQuery(query);
    }

    // ─── Cryptography ───────────────────────────────────────

    public byte[] encryptDocument(byte[] plaintext) throws Exception {
        SecretKeySpec keySpec = new SecretKeySpec(ENCRYPTION_KEY, "AES");
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec);
        return cipher.doFinal(plaintext);
    }

    public String hashPassword(String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] digest = md.digest(password.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(digest);
    }

    // ─── Webhook / SSRF ─────────────────────────────────────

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

    public Object loadCachedResult(String cacheFile) throws Exception {
        try (FileInputStream fis = new FileInputStream(cacheFile);
             ObjectInputStream ois = new ObjectInputStream(fis)) {
            return ois.readObject();
        }
    }
}

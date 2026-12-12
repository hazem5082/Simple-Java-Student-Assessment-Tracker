import java.io.*;
import java.nio.file.Files;
import java.security.*;
import java.util.*;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

public class StudentAssessmentTracker {
    // NOTE: Start of Hazem's work.
    static final Scanner INPUT = new Scanner(System.in);
    static final List<String[]> S = new ArrayList<>(), A = new ArrayList<>(), G = new ArrayList<>();
    static final File DATA = new File("data"), STORE = new File(DATA, "tracker.txt");
    static final String HEADER = "CN4001\t2", ID = "[A-Z0-9_-]{1,30}";
    static String user, salt, hash;
    static int fails;
    static long locked;
    static boolean loggedIn;

    static String pbkdf2(char[] pw, String salt) throws Exception {
        return Base64.getEncoder().encodeToString(SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(new PBEKeySpec(pw, Base64.getDecoder().decode(salt), 210_000, 256)).getEncoded());
    }

    static char[] password(String prompt) {
        Console c = System.console();
        if (c == null) { p("This console shows typed passwords. Use a terminal for hidden input."); return line(prompt).toCharArray(); }
        char[] v = c.readPassword("%s", prompt);
        if (v == null) throw new NoSuchElementException();
        return v;
    }

    static void setup() throws Exception {
        p("First run: create your account. There is no default password.");
        String name;
        while (!(name = line("Username (3-30 letters, numbers or underscore): ").trim().toLowerCase(Locale.ROOT)).matches("[a-z0-9_]{3,30}"))
            p("Invalid username.");
        while (true) {
            char[] pw = password("New password (12-128 characters, a letter and a number): ");
            if (pw.length < 12 || pw.length > 128 || new String(pw).chars().noneMatch(Character::isLetter)
                    || new String(pw).chars().noneMatch(Character::isDigit)) { p("Password does not meet the requirements."); continue; }
            if (!Arrays.equals(pw, password("Confirm password: "))) { p("Passwords do not match."); continue; }
            byte[] b = new byte[16];
            new SecureRandom().nextBytes(b);
            user = name; salt = Base64.getEncoder().encodeToString(b); hash = pbkdf2(pw, salt);
            break;
        }
        save();
        p("Account saved.");
    }

    static boolean login() throws Exception {
        p("\nLOGIN - enter a username, or 0 to exit.");
        String name = line("Username: ").trim().toLowerCase(Locale.ROOT);
        if (name.equals("0")) return false;
        String h = pbkdf2(password("Password: "), salt);
        Base64.Decoder d = Base64.getDecoder();
        boolean ok = name.equals(user) && MessageDigest.isEqual(d.decode(h), d.decode(hash));
        long now = System.currentTimeMillis();
        if (now < locked) { p("Login unsuccessful."); return true; }
        if (locked != 0) { fails = 0; locked = 0; }
        if (ok) fails = 0; else if (++fails >= 3) locked = now + 60000;
        save();
        if (!ok) { p("Login unsuccessful."); return true; }
        loggedIn = true;
        p("Welcome, " + user + ".");
        return true;
    }

    static void save() throws IOException {
        List<String> out = new ArrayList<>(Arrays.asList(HEADER, String.join("\t", "ACCOUNT", user, salt, hash, "" + fails, "" + locked)));
        for (List<String[]> l : Arrays.asList(S, A, G)) for (String[] r : l) out.add(String.join("\t", r));
        Files.write(STORE.toPath(), out);
    }

    static void load() throws Exception {
        if (!STORE.exists()) return;
        try (Scanner f = new Scanner(STORE, "UTF-8")) {
            if (!f.hasNextLine() || !f.nextLine().equals(HEADER)) throw new IOException();
            while (f.hasNextLine()) read(f.nextLine().split("\t", -1));
            if (f.ioException() != null) throw f.ioException();
        }
        if (user == null) throw new IOException();
        for (String[] g : G) {
            String[] s = find(S, g[1]), a = find(A, g[2]);
            if (s == null || a == null || !s[3].equals(a[3]) || Double.parseDouble(g[3]) > Double.parseDouble(a[4])) throw new IOException();
        }
    }

    static void read(String[] f) throws IOException {
        int n = f.length;
        if (f[0].equals("ACCOUNT") && n == 6 && user == null && f[1].matches("[a-z0-9_]{3,30}")
                && Base64.getDecoder().decode(f[2]).length == 16 && Base64.getDecoder().decode(f[3]).length == 32) {
            fails = Integer.parseInt(f[4]); locked = Long.parseLong(f[5]);
            if (fails < 0 || fails > 3 || locked < 0 || (fails == 3) != (locked > 0)) throw new IOException();
            user = f[1]; salt = f[2]; hash = f[3];
        } else if (f[0].equals("STUDENT") && n == 4 && S.size() < 1000 && f[1].matches(ID) && find(S, f[1]) == null
                && validText(f[2], 100) && validName(f[2]) && validText(f[3], 50)) S.add(f);
        else if (f[0].equals("ASSESSMENT") && n == 5 && A.size() < 500 && f[1].matches(ID) && find(A, f[1]) == null
                && validText(f[2], 100) && validText(f[3], 50) && Double.parseDouble(f[4]) > 0 && Double.parseDouble(f[4]) <= 1000000) A.add(norm(f, 4));
        else if (f[0].equals("GRADE") && n == 4 && G.size() < 100000 && f[1].matches(ID) && f[2].matches(ID)
                && grade(f[1], f[2]) == null && Double.parseDouble(f[3]) >= 0) G.add(norm(f, 3));
        else throw new IOException();
    }

    static String[] norm(String[] f, int i) { f[i] = "" + Double.parseDouble(f[i]); return f; }
    // NOTE: End of Hazem's work.

    // NOTE: Start of Sweillem's work.
    static String[] find(List<String[]> l, String id) { return l.stream().filter(r -> r[1].equals(id)).findFirst().orElse(null); }

    static void studentMenu() throws Exception {
        if (choice("1 Add student, 2 Find students / inspect group: ", 1, 2) == 2) {
            String q = line("ID, name or group (blank lists all): ").trim().toLowerCase(Locale.ROOT);
            int n = 0;
            for (String[] s : S) if ((s[1] + " " + s[2] + " " + s[3]).toLowerCase(Locale.ROOT).contains(q)) { showStudent(s); n++; }
            p(n + " student(s) found.");
            return;
        }
        if (reject(S.size() >= 1000, "Student limit reached.")) return;
        String id = identifier("New student ID: "), name;
        if (reject(find(S, id) != null, "Student ID already exists.")) return;
        while (!validName(name = text("Student name: ", 100))) p("Use letters, spaces, apostrophes, periods or hyphens.");
        String[] s = {"STUDENT", id, name, text("Group: ", 50).toUpperCase(Locale.ROOT)};
        showStudent(s);
        if (!confirm("Save student?")) return;
        S.add(s);
        save();
        p("Student saved.");
    }

    static void assessmentMenu() throws Exception {
        if (choice("1 Create assessment, 2 List assessments: ", 1, 2) == 2) {
            A.forEach(StudentAssessmentTracker::showAssessment);
            p(A.size() + " assessment(s).");
            return;
        }
        if (reject(A.size() >= 500, "Assessment limit reached.")) return;
        String id = identifier("New assessment ID: ");
        if (reject(find(A, id) != null, "Assessment ID already exists.")) return;
        String title = text("Assessment title: ", 100), group = text("Group: ", 50).toUpperCase(Locale.ROOT);
        String[] a = {"ASSESSMENT", id, title, group, "" + mark("Maximum mark: ", 1_000_000, false)};
        showAssessment(a);
        if (!confirm("Save assessment?")) return;
        A.add(a);
        save();
        p("Assessment saved.");
    }

    static void showStudent(String[] s) { p("Student: " + s[1] + " | " + s[2] + " | Group " + s[3]); }

    static void showAssessment(String[] a) {
        System.out.printf(Locale.ROOT, "Assessment: %s | %s | Group %s | Maximum %.2f%n", a[1], a[2], a[3], Double.parseDouble(a[4]));
    }
    // NOTE: End of Sweillem's work.

    // NOTE: Start of Hamza's work.
    static String[] grade(String sid, String aid) { return G.stream().filter(r -> r[1].equals(sid) && r[2].equals(aid)).findFirst().orElse(null); }

    static void enterGrade() throws Exception {
        String[] s = find(S, identifier("Student ID: ")), a = find(A, identifier("Assessment ID: "));
        if (reject(s == null || a == null, "Student or assessment not found.")) return;
        if (reject(!s[3].equals(a[3]), "Assessment does not belong to the student's group.")) return;
        String[] g = grade(s[1], a[1]);
        showStudent(s);
        showAssessment(a);
        p("Previous mark: " + (g == null ? "Not entered" : g[3]));
        String v = "" + mark("New mark: ", Double.parseDouble(a[4]), true);
        if (!confirm(g == null ? "Save this grade?" : "Confirm correction of the existing grade?")) return;
        if (g != null) g[3] = v;
        else if (reject(G.size() >= 100000, "Grade limit reached.")) return;
        else G.add(new String[]{"GRADE", s[1], a[1], v});
        save();
        p("Grade saved.");
    }

    static void missingGrades() {
        String[] a = find(A, identifier("Assessment ID: "));
        if (reject(a == null, "Assessment not found.")) return;
        showAssessment(a);
        int enrolled = 0;
        for (String[] s : S) if (s[3].equals(a[3])) enrolled++;
        p("Missing: " + printMissing(a, 0) + " of " + enrolled + " enrolled student(s).");
    }

    static int printMissing(String[] a, int i) {
        if (i == S.size()) return 0;
        String[] s = S.get(i);
        boolean missing = s[3].equals(a[3]) && grade(s[1], a[1]) == null;
        if (missing) { showStudent(s); p("  Not entered"); }
        return (missing ? 1 : 0) + printMissing(a, i + 1);
    }

    static void studentReport() {
        String[] s = find(S, identifier("Student ID: "));
        if (reject(s == null, "Student not found.")) return;
        showStudent(s);
        int recorded = 0, missing = 0;
        for (String[] a : A) {
            if (!s[3].equals(a[3])) continue;
            String[] g = grade(s[1], a[1]);
            if (g == null) { p(a[1] + " | " + a[2] + " | Not entered"); missing++; }
            else {
                double m = Double.parseDouble(g[3]), max = Double.parseDouble(a[4]);
                System.out.printf(Locale.ROOT, "%s | %s | %.2f / %.2f | %.2f%%%n", a[1], a[2], m, max, m / max * 100);
                recorded++;
            }
        }
        p("Recorded: " + recorded + " | Missing: " + missing);
    }
    // NOTE: End of Hamza's work.

    // NOTE: Start of Ahmed's work.
    public static void main(String[] args) {
        p("STUDENT ASSESSMENT AND REPORT TRACKER - CN4001");
        p("Private local records. Use fictional data for classroom demonstrations.");
        try {
            if (!DATA.isDirectory() && !DATA.mkdirs()) throw new IOException();
            load();
            if (user == null) setup();
            for (boolean run = true; run; ) {
                if (!loggedIn) { run = login(); continue; }
                p("\n1 Students (add / find)\n2 Assessments (create / list)\n3 Enter or correct grade\n4 Find missing grades\n5 View student report\n6 Logout\n7 Exit");
                switch (choice("Choose 1-7: ", 1, 7)) {
                    case 1: studentMenu(); break;
                    case 2: assessmentMenu(); break;
                    case 3: enterGrade(); break;
                    case 4: missingGrades(); break;
                    case 5: studentReport(); break;
                    case 6: loggedIn = false; p("Logged out."); break;
                    case 7: run = false;
                }
            }
            p("Goodbye.");
        } catch (NoSuchElementException e) {
            p("\nInput ended. Unsaved entry cancelled.");
        } catch (Exception e) {
            p("Unable to safely read or save records. Application stopped.");
            p("Keep the data file unchanged; check that storage is accessible.");
            System.exit(1);
        }
    }
    // NOTE: End of Ahmed's work.

    // NOTE: Start of Hussein's work.
    static void p(Object o) { System.out.println(o); }

    static String line(String prompt) { System.out.print(prompt); return INPUT.nextLine(); }

    static boolean reject(boolean condition, String message) { if (condition) p(message); return condition; }

    static String text(String prompt, int limit) {
        while (true) {
            String v = line(prompt).trim();
            if (validText(v, limit)) return v;
            p("Enter 1-" + limit + " characters without control characters.");
        }
    }

    static String identifier(String prompt) {
        while (true) {
            String v = text(prompt, 30).toUpperCase(Locale.ROOT);
            if (v.matches(ID)) return v;
            p("Use letters, numbers, underscore or hyphen.");
        }
    }

    static int choice(String prompt, int min, int max) {
        while (true) {
            try { int v = Integer.parseInt(line(prompt).trim()); if (v >= min && v <= max) return v; }
            catch (NumberFormatException ignored) { }
            p("Enter a whole number from " + min + " to " + max + ".");
        }
    }

    static double mark(String prompt, double max, boolean allowZero) {
        while (true) {
            String in = line(prompt).trim();
            if (in.matches("\\d{1,7}(\\.\\d{1,2})?")) {
                double v = Double.parseDouble(in);
                if (v <= max && (v > 0 || allowZero && v == 0)) return v;
            }
            p("Enter " + (allowZero ? "0" : "a positive value") + " up to " + max + ", using at most two decimal places.");
        }
    }

    static boolean confirm(String prompt) {
        while (true) {
            String a = line(prompt + " (y/n): ").trim();
            if (a.equalsIgnoreCase("y") || a.equalsIgnoreCase("n")) return a.equalsIgnoreCase("y");
            p("Enter y or n.");
        }
    }

    static boolean validText(String v, int limit) { return !v.trim().isEmpty() && v.length() <= limit && v.chars().noneMatch(Character::isISOControl); }

    static boolean validName(String v) {
        return v.chars().anyMatch(Character::isLetter)
                && v.chars().allMatch(c -> Character.isLetter(c) || Character.getType(c) / 3 == 2 || " .'-".indexOf(c) >= 0);
    }
    // NOTE: End of Hussein's work.
}

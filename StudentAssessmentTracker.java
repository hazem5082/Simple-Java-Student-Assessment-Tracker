import java.io.Console;
import java.io.IOException;
import java.io.File;
import java.io.PrintWriter;
import java.security.*;
import java.util.*;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
public class StudentAssessmentTracker {
    // NOTE: Start of Hazem's work.
    private static final Scanner INPUT = new Scanner(System.in);
    private static final Student[] students = new Student[1000];
    private static final Assessment[] assessments = new Assessment[500];
    private static final Grade[] grades = new Grade[100000];
    private static int studentCount, assessmentCount, gradeCount;
    private static final File DATA = new File("data");
    private static final File STORE = new File(DATA, "tracker.txt");
    private static final int HASH_ITERATIONS = 210_000;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static Account account;
    private static boolean loggedIn;
    static class Account {
        private final String username, salt, hash;
        private int failures;
        private long lockedUntil;
        Account(String username, String salt, String hash) {
            this.username = username;
            this.salt = salt;
            this.hash = hash;
        }
        String getUsername() { return username; }
        String getSalt() { return salt; }
        String getHash() { return hash; }
        String record() {
            return "ACCOUNT\t" + username + "\t" + salt + "\t" + hash + "\t" + failures + "\t" + lockedUntil;
        }
        long getLockedUntil() { return lockedUntil; }
        void resetLogin() { failures = 0; lockedUntil = 0; }
        void failedLogin(long now) {
            failures++;
            if (failures >= 3) lockedUntil = now + 60000;
        }
        void restoreLogin(int failures, long lockedUntil) throws IOException {
            if (failures < 0 || failures > 3 || lockedUntil < 0
                    || (failures == 3) != (lockedUntil > 0)) throw new IOException();
            this.failures = failures;
            this.lockedUntil = lockedUntil;
        }
    }
    static String hashPassword(char[] password, String salt) throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(password, Base64.getDecoder().decode(salt),
                HASH_ITERATIONS, 256);
        try {
            return Base64.getEncoder().encodeToString(
                    SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded());
        } finally {
            spec.clearPassword();
        }
    }
    static char[] password(String prompt) {
        Console console = System.console();
        if (console != null) {
            char[] value = console.readPassword("%s", prompt);
            if (value == null) throw new NoSuchElementException();
            return value;
        }
        System.out.println("This console shows typed passwords. Use a terminal for hidden input.");
        return line(prompt).toCharArray();
    }
    static Account newAccount(String username) throws GeneralSecurityException {
        while (true) {
            char[] first = password("New password (12-128 characters, a letter and a number): ");
            char[] second = null;
            try {
                boolean letter = false, digit = false;
                for (char c : first) {
                    if (Character.isLetter(c)) letter = true;
                    if (Character.isDigit(c)) digit = true;
                }
                if (first.length < 12 || first.length > 128 || !letter || !digit) {
                    System.out.println("Password does not meet the requirements.");
                    continue;
                }
                second = password("Confirm password: ");
                if (!Arrays.equals(first, second)) {
                    System.out.println("Passwords do not match.");
                    continue;
                }
                byte[] salt = new byte[16];
                RANDOM.nextBytes(salt);
                String encodedSalt = Base64.getEncoder().encodeToString(salt);
                return new Account(username, encodedSalt, hashPassword(first, encodedSalt));
            } finally {
                Arrays.fill(first, '\0');
                if (second != null) Arrays.fill(second, '\0');
            }
        }
    }
    static String username() {
        while (true) {
            String value = line("Username (3-30 letters, numbers or underscore): ").trim()
                    .toLowerCase(Locale.ROOT);
            if (validUsername(value)) return value;
            System.out.println("Invalid username.");
        }
    }
    static void setup() throws IOException, GeneralSecurityException {
        System.out.println("First run: create your account. There is no default password.");
        String name = username();
        account = newAccount(name);
        save();
        System.out.println("Account saved.");
    }
    static boolean login() throws IOException, GeneralSecurityException {
        System.out.println("\nLOGIN - enter a username, or 0 to exit.");
        String name = line("Username: ").trim().toLowerCase(Locale.ROOT);
        if (name.equals("0")) return false;
        char[] secret = password("Password: ");
        try {
            String candidate = hashPassword(secret, account.getSalt());
            boolean correct = name.equals(account.getUsername()) && MessageDigest.isEqual(
                    Base64.getDecoder().decode(candidate), Base64.getDecoder().decode(account.getHash()));
            long now = System.currentTimeMillis();
            if (now < account.getLockedUntil()) {
                System.out.println("Login unsuccessful.");
                return true;
            }
            if (account.getLockedUntil() != 0) account.resetLogin();
            if (!correct) {
                account.failedLogin(now);
                save();
                System.out.println("Login unsuccessful.");
                return true;
            }
            account.resetLogin();
            save();
            loggedIn = true;
            System.out.println("Welcome, " + account.getUsername() + ".");
            return true;
        } finally {
            Arrays.fill(secret, '\0');
        }
    }
    static void save() throws IOException {
        try (PrintWriter out = new PrintWriter(STORE, "UTF-8")) {
            out.println("CN4001\t2");
            out.println(account.record());
            for (int i = 0; i < studentCount; i++) out.println(students[i].record());
            for (int i = 0; i < assessmentCount; i++) out.println(assessments[i].record());
            for (int i = 0; i < gradeCount; i++) out.println(grades[i].record());
            if (out.checkError()) throw new IOException();
        }
    }
    static void readRecord(String[] f) throws IOException {
        switch (f[0]) {
            case "ACCOUNT":
                if (f.length != 6 || account != null || !validUsername(f[1])
                        || Base64.getDecoder().decode(f[2]).length != 16
                        || Base64.getDecoder().decode(f[3]).length != 32) throw new IOException();
                account = new Account(f[1], f[2], f[3]);
                account.restoreLogin(Integer.parseInt(f[4]), Long.parseLong(f[5]));
                break;
            case "STUDENT":
                if (f.length != 4 || studentCount == students.length || !validId(f[1])
                        || findStudent(f[1]) != null || !validText(f[2], 100)
                        || !validName(f[2]) || !validText(f[3], 50)) throw new IOException();
                students[studentCount++] = new Student(f[1], f[2], f[3]);
                break;
            case "ASSESSMENT":
                if (f.length != 5 || assessmentCount == assessments.length || !validId(f[1])
                        || findAssessment(f[1]) != null || !validText(f[2], 100)
                        || !validText(f[3], 50)) throw new IOException();
                double maximum = Double.parseDouble(f[4]);
                if (!Double.isFinite(maximum) || maximum <= 0 || maximum > 1000000) throw new IOException();
                assessments[assessmentCount++] = new Assessment(f[1], f[2], f[3], maximum);
                break;
            case "GRADE":
                if (f.length != 4 || gradeCount == grades.length || !validId(f[1]) || !validId(f[2])
                        || findGrade(f[1], f[2]) != null) throw new IOException();
                double value = Double.parseDouble(f[3]);
                if (!Double.isFinite(value) || value < 0) throw new IOException();
                grades[gradeCount++] = new Grade(f[1], f[2], value);
                break;
            default:
                throw new IOException();
        }
    }
    static void load() throws IOException {
        if (STORE.exists()) {
            try (Scanner file = new Scanner(STORE, "UTF-8")) {
                if (!file.hasNextLine() || !file.nextLine().equals("CN4001\t2")) throw new IOException();
                while (file.hasNextLine()) readRecord(file.nextLine().split("\t", -1));
                if (file.ioException() != null) throw file.ioException();
            }
        } else {
            return;
        }
        if (account == null) throw new IOException();
        for (int i = 0; i < gradeCount; i++) {
            Grade g = grades[i];
            Student student = findStudent(g.getStudentId());
            Assessment assessment = findAssessment(g.getAssessmentId());
            if (student == null || assessment == null || !student.getGroup().equals(assessment.getGroup())
                    || g.getMark() > assessment.getMaximum()) throw new IOException();
        }
    }
    // NOTE: End of Hazem's work.

    // NOTE: Start of Sweillem's work.
    static class Student {
        private final String id, name, group;
        Student(String id, String name, String group) {
            this.id = id; this.name = name; this.group = group;
        }
        String getId() { return id; }
        String getName() { return name; }
        String record() { return "STUDENT\t" + id + "\t" + name + "\t" + group; }
        String getGroup() { return group; }
    }
    static class Assessment {
        private final String id, title, group;
        private final double maximum;
        Assessment(String id, String title, String group, double maximum) {
            this.id = id; this.title = title; this.group = group; this.maximum = maximum;
        }
        String getId() { return id; }
        String getTitle() { return title; }
        String getGroup() { return group; }
        double getMaximum() { return maximum; }
        String record() { return "ASSESSMENT\t" + id + "\t" + title + "\t" + group + "\t" + maximum; }
    }
    static void studentMenu() throws IOException {
        int option = choice("1 Add student, 2 Find students / inspect group: ", 1, 2);
        if (option == 2) {
            String query = line("ID, name or group (blank lists all): ").trim().toLowerCase(Locale.ROOT);
            int count = 0;
            for (int i = 0; i < studentCount; i++) {
            Student student = students[i];
                String searchable = student.getId() + " " + student.getName() + " " + student.getGroup();
                if (searchable.toLowerCase(Locale.ROOT).contains(query)) {
                    showStudent(student);
                    count++;
                }
            }
            System.out.println(count + " student(s) found.");
            return;
        }
        if (reject(studentCount == students.length, "Student limit reached.")) return;
        String id = identifier("New student ID: ");
        if (reject(findStudent(id) != null, "Student ID already exists.")) return;
        String name;
        while (true) {
            name = text("Student name: ", 100);
            if (validName(name)) break;
            System.out.println("Use letters, spaces, apostrophes, periods or hyphens.");
        }
        String group = text("Group: ", 50).toUpperCase(Locale.ROOT);
        Student student = new Student(id, name, group);
        showStudent(student);
        if (!confirm("Save student?")) return;
        students[studentCount++] = student;
        save();
        System.out.println("Student saved.");
    }
    static void assessmentMenu() throws IOException {
        int option = choice("1 Create assessment, 2 List assessments: ", 1, 2);
        if (option == 2) {
            for (int i = 0; i < assessmentCount; i++) showAssessment(assessments[i]);
            System.out.println(assessmentCount + " assessment(s).");
            return;
        }
        if (reject(assessmentCount == assessments.length, "Assessment limit reached.")) return;
        String id = identifier("New assessment ID: ");
        if (reject(findAssessment(id) != null, "Assessment ID already exists.")) return;
        String title = text("Assessment title: ", 100);
        String group = text("Group: ", 50).toUpperCase(Locale.ROOT);
        double maximum = mark("Maximum mark: ", 1_000_000, false);
        Assessment assessment = new Assessment(id, title, group, maximum);
        showAssessment(assessment);
        if (!confirm("Save assessment?")) return;
        assessments[assessmentCount++] = assessment;
        save();
        System.out.println("Assessment saved.");
    }
    static void showStudent(Student student) {
        System.out.println("Student: " + student.getId() + " | " + student.getName() + " | Group " + student.getGroup());
    }
    static void showAssessment(Assessment assessment) {
        System.out.printf(Locale.ROOT, "Assessment: %s | %s | Group %s | Maximum %.2f%n",
                assessment.getId(), assessment.getTitle(), assessment.getGroup(), assessment.getMaximum());
    }
    static Student findStudent(String id) {
        for (int i = 0; i < studentCount; i++)
            if (students[i].getId().equals(id)) return students[i];
        return null;
    }
    static Assessment findAssessment(String id) {
        for (int i = 0; i < assessmentCount; i++)
            if (assessments[i].getId().equals(id)) return assessments[i];
        return null;
    }
    // NOTE: End of Sweillem's work.

    // NOTE: Start of Hamza's work.
    static class Grade {
        private final String studentId, assessmentId;
        private double mark;
        Grade(String studentId, String assessmentId, double mark) {
            this.studentId = studentId; this.assessmentId = assessmentId; this.mark = mark;
        }
        String getStudentId() { return studentId; }
        String getAssessmentId() { return assessmentId; }
        double getMark() { return mark; }
        String record() { return "GRADE\t" + studentId + "\t" + assessmentId + "\t" + mark; }
        boolean setMark(double value, double maximum) {
            if (!Double.isFinite(value) || value < 0 || value > maximum) return false;
            mark = value;
            return true;
        }
    }
    static Grade findGrade(String studentId, String assessmentId) {
        for (int i = 0; i < gradeCount; i++) {
            Grade grade = grades[i];
            if (grade.getStudentId().equals(studentId) && grade.getAssessmentId().equals(assessmentId)) return grade;
        }
        return null;
    }
    static void enterGrade() throws IOException {
        if (!loggedIn) return;
        Student student = findStudent(identifier("Student ID: "));
        Assessment assessment = findAssessment(identifier("Assessment ID: "));
        if (reject(student == null || assessment == null, "Student or assessment not found.")) return;
        if (reject(!student.getGroup().equals(assessment.getGroup()), "Assessment does not belong to the student's group.")) return;
        Grade previous = findGrade(student.getId(), assessment.getId());
        showStudent(student);
        showAssessment(assessment);
        System.out.println("Previous mark: " + (previous == null ? "Not entered" : previous.getMark()));
        double value = mark("New mark: ", assessment.getMaximum(), true);
        if (!confirm(previous == null ? "Save this grade?" : "Confirm correction of the existing grade?")) return;
        if (previous == null) {
            if (reject(gradeCount == grades.length, "Grade limit reached.")) return;
            grades[gradeCount++] = new Grade(student.getId(), assessment.getId(), value);
        } else if (!previous.setMark(value, assessment.getMaximum())) return;
        save();
        System.out.println("Grade saved.");
    }
    static void missingGrades() {
        Assessment assessment = findAssessment(identifier("Assessment ID: "));
        if (reject(assessment == null, "Assessment not found.")) return;
        showAssessment(assessment);
        int enrolled = 0;
        for (int i = 0; i < studentCount; i++)
            if (students[i].getGroup().equals(assessment.getGroup())) enrolled++;
        int missing = printMissing(students, assessment, 0);
        System.out.println("Missing: " + missing + " of " + enrolled + " enrolled student(s).");
    }
    static int printMissing(Student[] group, Assessment assessment, int index) {
        if (index == studentCount) return 0;
        int missing = 0;
        Student student = group[index];
        if (student.getGroup().equals(assessment.getGroup())
                && findGrade(student.getId(), assessment.getId()) == null) {
            showStudent(student);
            System.out.println("  Not entered");
            missing = 1;
        }
        return missing + printMissing(group, assessment, index + 1);
    }
    static void studentReport() {
        Student student = findStudent(identifier("Student ID: "));
        if (reject(student == null, "Student not found.")) return;
        showStudent(student);
        int recorded = 0, missing = 0;
        for (int i = 0; i < assessmentCount; i++) {
            Assessment assessment = assessments[i];
            if (!student.getGroup().equals(assessment.getGroup())) continue;
            Grade grade = findGrade(student.getId(), assessment.getId());
            if (grade == null) {
                System.out.println(assessment.getId() + " | " + assessment.getTitle() + " | Not entered");
                missing++;
            } else {
                System.out.printf(Locale.ROOT, "%s | %s | %.2f / %.2f | %.2f%%%n",
                        assessment.getId(), assessment.getTitle(), grade.getMark(), assessment.getMaximum(),
                        grade.getMark() / assessment.getMaximum() * 100);
                recorded++;
            }
        }
        System.out.println("Recorded: " + recorded + " | Missing: " + missing);
    }
    // NOTE: End of Hamza's work.

    // NOTE: Start of Ahmed's work.
    public static void main(String[] args) {
        System.out.println("STUDENT ASSESSMENT AND REPORT TRACKER - CN4001");
        System.out.println("Private local records. Use fictional data for classroom demonstrations.");
        try {
            if (!DATA.isDirectory() && !DATA.mkdirs()) throw new IOException();
            load();
            if (account == null) setup();
            boolean running = true;
            while (running) {
                if (!loggedIn) {
                    running = login();
                    continue;
                }
                System.out.println("\n1 Students (add / find)\n2 Assessments (create / list)"
                        + "\n3 Enter or correct grade\n4 Find missing grades\n5 View student report"
                        + "\n6 Logout\n7 Exit");
                switch (choice("Choose 1-7: ", 1, 7)) {
                    case 1: studentMenu(); break;
                    case 2: assessmentMenu(); break;
                    case 3: enterGrade(); break;
                    case 4: missingGrades(); break;
                    case 5: studentReport(); break;
                    case 6: loggedIn = false; System.out.println("Logged out."); break;
                    case 7: running = false; break;
                    default: System.out.println("Invalid menu choice.");
                }
            }
            System.out.println("Goodbye.");
        } catch (NoSuchElementException e) {
            System.out.println("\nInput ended. Unsaved entry cancelled.");
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            System.out.println("Unable to safely read or save records. Application stopped.");
            System.out.println("Keep the data file unchanged; check that storage is accessible.");
            System.exit(1);
        }
    }
    // NOTE: End of Ahmed's work.

    // NOTE: Start of Hussein's work.
    static String line(String prompt) {
        System.out.print(prompt);
        return INPUT.nextLine();
    }
    static String text(String prompt, int limit) {
        while (true) {
            String value = line(prompt).trim();
            if (validText(value, limit)) return value;
            System.out.println("Enter 1-" + limit + " characters without control characters.");
        }
    }
    static String identifier(String prompt) {
        while (true) {
            String value = text(prompt, 30).toUpperCase(Locale.ROOT);
            if (validId(value)) return value;
            System.out.println("Use letters, numbers, underscore or hyphen.");
        }
    }
    static int choice(String prompt, int min, int max) {
        while (true) {
            try {
                int value = Integer.parseInt(line(prompt).trim());
                if (value >= min && value <= max) return value;
            } catch (NumberFormatException ignored) { }
            System.out.println("Enter a whole number from " + min + " to " + max + ".");
        }
    }
    static double mark(String prompt, double maximum, boolean allowZero) {
        while (true) {
            String input = line(prompt).trim();
            if (validMarkFormat(input)) {
                double value = Double.parseDouble(input);
                if (value <= maximum && (value > 0 || allowZero && value == 0)) return value;
            }
            String minimum = allowZero ? "0" : "a positive value";
            System.out.println("Enter " + minimum + " up to "
                    + maximum + ", using at most two decimal places.");
        }
    }
    static boolean confirm(String prompt) {
        while (true) {
            String answer = line(prompt + " (y/n): ").trim();
            if (answer.equalsIgnoreCase("y")) return true;
            if (answer.equalsIgnoreCase("n")) return false;
            System.out.println("Enter y or n.");
        }
    }
    static boolean validCode(String value, String allowed, int minimum) {
        if (value.length() < minimum || value.length() > 30) return false;
        for (int i = 0; i < value.length(); i++)
            if (allowed.indexOf(value.charAt(i)) < 0) return false;
        return true;
    }
    static boolean validId(String value) {
        return validCode(value, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-", 1);
    }
    static boolean validUsername(String value) {
        return validCode(value, "abcdefghijklmnopqrstuvwxyz0123456789_", 3);
    }
    static boolean validName(String value) {
        boolean hasLetter = false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            int type = Character.getType(c);
            if (Character.isLetter(c)) hasLetter = true;
            else if (type != Character.NON_SPACING_MARK && type != Character.COMBINING_SPACING_MARK
                    && type != Character.ENCLOSING_MARK && " .'-".indexOf(c) < 0) return false;
        }
        return hasLetter;
    }
    static boolean validMarkFormat(String value) {
        int dot = value.indexOf('.');
        int whole = value.length();
        if (dot >= 0) whole = dot;
        if (whole < 1 || whole > 7 || (dot >= 0 && (value.length() - dot < 2
                || value.length() - dot > 3))) return false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if ((c < '0' || c > '9') && i != dot) return false;
        }
        return true;
    }
    static boolean validText(String value, int limit) {
        if (value.trim().isEmpty() || value.length() > limit) return false;
        for (int i = 0; i < value.length(); i++)
            if (Character.isISOControl(value.charAt(i))) return false;
        return true;
    }
    static boolean reject(boolean condition, String message) {
        if (condition) System.out.println(message);
        return condition;
    }
    // NOTE: End of Hussein's work.
}

import java.io.Console;
import java.io.IOException;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.PrintWriter;
import java.security.*;
import java.util.*;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

public class StudentAssessmentTracker {
    // NOTE: Start of Hazem's work.
    private static final Scanner INPUT = new Scanner(System.in);
    private static final Account[] accounts = new Account[100];
    private static final Student[] students = new Student[1000];
    private static final Assessment[] assessments = new Assessment[500];
    private static final Grade[] grades = new Grade[100000];
    private static int accountCount, studentCount, assessmentCount, gradeCount;
    private static final File DATA = new File("data");
    private static final File STORE = new File(DATA, "tracker.txt");
    private static final File BACKUP = new File(DATA, "tracker.txt.bak");
    private static final int HASH_ITERATIONS = 210_000;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static Account current;

    static class Account {
        private final String username, role, salt, hash;
        private int failures;
        private long lockedUntil;

        Account(String username, String role, String salt, String hash) {
            this.username = username;
            this.role = role;
            this.salt = salt;
            this.hash = hash;
        }

        String getUsername() { return username; }
        String getRole() { return role; }
        String getSalt() { return salt; }
        String getHash() { return hash; }
        int getFailures() { return failures; }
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

    static Account newAccount(String username, String role) throws GeneralSecurityException {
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
                return new Account(username, role, encodedSalt, hashPassword(first, encodedSalt));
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
        System.out.println("First run: create the teacher account. There is no default password.");
        String name = username();
        accounts[accountCount++] = newAccount(name, "TEACHER");
        save();
        System.out.println("Teacher account saved.");
    }

    static boolean login() throws IOException, GeneralSecurityException {
        System.out.println("\nLOGIN - enter a username, or 0 to exit.");
        String name = line("Username: ").trim().toLowerCase(Locale.ROOT);
        if (name.equals("0")) return false;
        char[] secret = password("Password: ");
        Account account = findAccount(name);
        try {
            String salt = "AAAAAAAAAAAAAAAAAAAAAA==";
            if (account != null) salt = account.getSalt();
            String candidate = hashPassword(secret, salt);
            boolean correct = account != null && MessageDigest.isEqual(
                    Base64.getDecoder().decode(candidate), Base64.getDecoder().decode(account.getHash()));
            long now = System.currentTimeMillis();
            if (account != null && now < account.getLockedUntil()) {
                System.out.println("Login unsuccessful.");
                return true;
            }
            if (account != null && account.getLockedUntil() != 0) {
                account.resetLogin();
            }
            if (!correct) {
                if (account != null) {
                    account.failedLogin(now);
                    save();
                }
                System.out.println("Login unsuccessful.");
                return true;
            }
            account.resetLogin();
            save();
            current = account;
            System.out.println("Welcome, " + current.getUsername() + " (" + current.getRole() + ").");
            return true;
        } finally {
            Arrays.fill(secret, '\0');
        }
    }

    static boolean teacher() {
        if (current != null && current.getRole().equals("TEACHER")) return true;
        System.out.println("Permission denied: teacher account required.");
        return false;
    }

    static void manageAccounts() throws IOException, GeneralSecurityException {
        if (!teacher()) return;
        if (accountCount == accounts.length) {
            System.out.println("Account limit reached.");
            return;
        }
        String name = username();
        if (findAccount(name) != null) {
            System.out.println("Username already exists.");
            return;
        }
        int role = choice("Role: 1 Teacher, 2 Assistant: ", 1, 2);
        String roleName = "ASSISTANT";
        if (role == 1) roleName = "TEACHER";
        Account account = newAccount(name, roleName);
        accounts[accountCount++] = account;
        save();
        System.out.println("Account saved.");
    }

    static void copyFile(File source, File target) throws IOException {
        try (FileInputStream input = new FileInputStream(source);
             FileOutputStream output = new FileOutputStream(target)) {
            byte[] buffer = new byte[4096];
            int count;
            while ((count = input.read(buffer)) != -1) output.write(buffer, 0, count);
        }
    }

    static void save() throws IOException {
        File pending = new File(DATA, "tracker.tmp");
        try (PrintWriter out = new PrintWriter(pending, "UTF-8")) {
            out.println("CN4001\t1");
            for (int i = 0; i < accountCount; i++) {
                Account a = accounts[i];
                out.println("ACCOUNT\t" + a.getUsername() + "\t" + a.getRole() + "\t"
                        + a.getSalt() + "\t" + a.getHash() + "\t" + a.getFailures()
                        + "\t" + a.getLockedUntil());
            }
            for (int i = 0; i < studentCount; i++) {
                Student t = students[i];
                out.println("STUDENT\t" + t.getId() + "\t" + t.getName() + "\t" + t.getGroup());
            }
            for (int i = 0; i < assessmentCount; i++) {
                Assessment a = assessments[i];
                out.println("ASSESSMENT\t" + a.getId() + "\t" + a.getTitle() + "\t"
                        + a.getGroup() + "\t" + a.getMaximum());
            }
            for (int i = 0; i < gradeCount; i++) {
                Grade g = grades[i];
                out.println("GRADE\t" + g.getStudentId() + "\t" + g.getAssessmentId() + "\t" + g.getMark());
            }
            if (out.checkError()) throw new IOException();
        }
        if (STORE.exists()) copyFile(STORE, BACKUP);
        else copyFile(pending, BACKUP);
        copyFile(pending, STORE);
    }

    static void readRecord(String[] f) throws IOException {
        switch (f[0]) {
            case "ACCOUNT":
                if (f.length != 7 || accountCount == accounts.length || !validUsername(f[1])
                        || findAccount(f[1]) != null || !(f[2].equals("TEACHER") || f[2].equals("ASSISTANT"))
                        || Base64.getDecoder().decode(f[3]).length != 16
                        || Base64.getDecoder().decode(f[4]).length != 32) throw new IOException();
                Account account = new Account(f[1], f[2], f[3], f[4]);
                account.restoreLogin(Integer.parseInt(f[5]), Long.parseLong(f[6]));
                accounts[accountCount++] = account;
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
                if (!file.hasNextLine() || !file.nextLine().equals("CN4001\t1")) throw new IOException();
                while (file.hasNextLine()) readRecord(file.nextLine().split("\t", -1));
                if (file.ioException() != null) throw file.ioException();
            }
        } else {
            if (BACKUP.exists()) throw new IOException();
            return;
        }
        boolean hasTeacher = false;
        for (int i = 0; i < accountCount; i++) {
            if (accounts[i].getRole().equals("TEACHER")) hasTeacher = true;
        }
        if (!hasTeacher) throw new IOException();
        for (int i = 0; i < gradeCount; i++) {
            Grade g = grades[i];
            Student student = findStudent(g.getStudentId());
            Assessment assessment = findAssessment(g.getAssessmentId());
            if (student == null || assessment == null || !student.getGroup().equals(assessment.getGroup())
                    || g.getMark() > assessment.getMaximum()) throw new IOException();
        }
    }

    static Account findAccount(String username) {
        for (int i = 0; i < accountCount; i++) {
            Account account = accounts[i];
            if (account.getUsername().equals(username)) return account;
        }
        return null;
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
        if (!teacher()) return;
        if (studentCount == students.length) {
            System.out.println("Student limit reached.");
            return;
        }
        String id = identifier("New student ID: ");
        if (findStudent(id) != null) {
            System.out.println("Student ID already exists.");
            return;
        }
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
        if (!teacher()) return;
        if (assessmentCount == assessments.length) {
            System.out.println("Assessment limit reached.");
            return;
        }
        String id = identifier("New assessment ID: ");
        if (findAssessment(id) != null) {
            System.out.println("Assessment ID already exists.");
            return;
        }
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
        for (int i = 0; i < studentCount; i++) {
            Student student = students[i];
            if (student.getId().equals(id)) return student;
        }
        return null;
    }

    static Assessment findAssessment(String id) {
        for (int i = 0; i < assessmentCount; i++) {
            Assessment assessment = assessments[i];
            if (assessment.getId().equals(id)) return assessment;
        }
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
        boolean setMark(double value, double maximum) {
            if (!Double.isFinite(value) || value < 0 || value > maximum) return false;
            mark = value;
            return true;
        }
    }

    static Grade findGrade(String studentId, String assessmentId) {
        for (int i = 0; i < gradeCount; i++) {
            Grade grade = grades[i];
            if (grade.getStudentId().equals(studentId) && grade.getAssessmentId().equals(assessmentId)) {
                return grade;
            }
        }
        return null;
    }

    static void enterGrade() throws IOException {
        if (current == null) return;
        Student student = findStudent(identifier("Student ID: "));
        Assessment assessment = findAssessment(identifier("Assessment ID: "));
        if (student == null || assessment == null) {
            System.out.println("Student or assessment not found.");
            return;
        }
        if (!student.getGroup().equals(assessment.getGroup())) {
            System.out.println("Assessment does not belong to the student's group.");
            return;
        }
        Grade previous = findGrade(student.getId(), assessment.getId());
        if (previous != null && !teacher()) return;
        showStudent(student);
        showAssessment(assessment);
        if (previous == null) {
            System.out.println("Previous mark: Not entered");
        } else {
            System.out.println("Previous mark: " + previous.getMark());
        }
        double value = mark("New mark: ", assessment.getMaximum(), true);
        String question = "Save this grade?";
        if (previous != null) question = "Confirm correction of the existing grade?";
        if (!confirm(question)) return;
        if (previous == null) {
            if (gradeCount == grades.length) {
                System.out.println("Grade limit reached.");
                return;
            }
            grades[gradeCount++] = new Grade(student.getId(), assessment.getId(), value);
        } else {
            if (!previous.setMark(value, assessment.getMaximum())) return;
        }
        save();
        System.out.println("Grade saved.");
    }

    static void missingGrades() {
        Assessment assessment = findAssessment(identifier("Assessment ID: "));
        if (assessment == null) {
            System.out.println("Assessment not found.");
            return;
        }
        showAssessment(assessment);
        int enrolled = 0;
        for (int i = 0; i < studentCount; i++) {
            if (students[i].getGroup().equals(assessment.getGroup())) enrolled++;
        }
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
        if (student == null) {
            System.out.println("Student not found.");
            return;
        }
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
            if (accountCount == 0) setup();
            boolean running = true;
            while (running) {
                if (current == null) {
                    running = login();
                    continue;
                }
                System.out.println("\n1 Students (add / find)\n2 Assessments (create / list)"
                        + "\n3 Enter or correct grade\n4 Find missing grades\n5 View student report"
                        + "\n6 Manage accounts\n7 Logout\n8 Exit");
                switch (choice("Choose 1-8: ", 1, 8)) {
                    case 1:
                        studentMenu();
                        break;
                    case 2:
                        assessmentMenu();
                        break;
                    case 3:
                        enterGrade();
                        break;
                    case 4:
                        missingGrades();
                        break;
                    case 5:
                        studentReport();
                        break;
                    case 6:
                        manageAccounts();
                        break;
                    case 7:
                        current = null;
                        System.out.println("Logged out.");
                        break;
                    case 8:
                        running = false;
                        break;
                    default:
                        System.out.println("Invalid menu choice.");
                }
            }
            System.out.println("Goodbye.");
        } catch (NoSuchElementException e) {
            System.out.println("\nInput ended. Unsaved entry cancelled.");
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            System.out.println("Unable to safely read or save records. Application stopped.");
            System.out.println("Keep data files unchanged; ask the teacher to check storage and the backup.");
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
                if (value <= maximum && value > 0) return value;
                if (allowZero && value == 0) return value;
            }
            String minimum = "a positive value";
            if (allowZero) minimum = "0";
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

    static boolean validId(String value) {
        if (value.length() < 1 || value.length() > 30) return false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            boolean letter = c >= 'A' && c <= 'Z';
            boolean digit = c >= '0' && c <= '9';
            if (!letter && !digit && c != '_' && c != '-') return false;
        }
        return true;
    }

    static boolean validUsername(String value) {
        if (value.length() < 3 || value.length() > 30) return false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            boolean letter = c >= 'a' && c <= 'z';
            boolean digit = c >= '0' && c <= '9';
            if (!letter && !digit && c != '_') return false;
        }
        return true;
    }

    static boolean validName(String value) {
        boolean hasLetter = false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (Character.isLetter(c)) {
                hasLetter = true;
            } else {
                int type = Character.getType(c);
                boolean accent = type == Character.NON_SPACING_MARK
                        || type == Character.COMBINING_SPACING_MARK
                        || type == Character.ENCLOSING_MARK;
                if (!accent && c != ' ' && c != '.' && c != '\'' && c != '-') return false;
            }
        }
        return hasLetter;
    }

    static boolean validMarkFormat(String value) {
        int wholeDigits = 0;
        int decimalDigits = 0;
        boolean hasDot = false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '.' && !hasDot) {
                hasDot = true;
            } else if (c >= '0' && c <= '9') {
                if (hasDot) decimalDigits++;
                else wholeDigits++;
            } else {
                return false;
            }
        }
        if (wholeDigits < 1 || wholeDigits > 7) return false;
        if (hasDot && (decimalDigits < 1 || decimalDigits > 2)) return false;
        if (value.charAt(0) == '.') return false;
        return true;
    }

    static boolean validText(String value, int limit) {
        if (value.trim().isEmpty() || value.length() > limit) return false;
        for (int i = 0; i < value.length(); i++) {
            if (Character.isISOControl(value.charAt(i))) return false;
        }
        return true;
    }
    // NOTE: End of Hussein's work.
}

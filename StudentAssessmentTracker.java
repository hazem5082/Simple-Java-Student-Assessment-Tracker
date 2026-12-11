import java.io.Console;
import java.io.IOException;
import java.io.Reader;
import java.io.Writer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

public class StudentAssessmentTracker {
    // NOTE: Start of Hazem's work.
    static final Scanner INPUT = new Scanner(System.in);
    static final ArrayList<Account> accounts = new ArrayList<>();
    static final ArrayList<Student> students = new ArrayList<>();
    static final ArrayList<Assessment> assessments = new ArrayList<>();
    static final ArrayList<Grade> grades = new ArrayList<>();
    static final Path DATA = Paths.get("data");
    static final Path STORE = DATA.resolve("tracker.properties");
    static final int HASH_ITERATIONS = 210_000;
    static final SecureRandom RANDOM = new SecureRandom();
    static Account current;

    static class Account {
        String username, role, salt, hash;
        int failures;
        long lockedUntil;
        Account(String username, String role, String salt, String hash) {
            this.username = username;
            this.role = role;
            this.salt = salt;
            this.hash = hash;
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
        accounts.add(newAccount(name, "TEACHER"));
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
            if (account != null) salt = account.salt;
            String candidate = hashPassword(secret, salt);
            boolean correct = account != null && MessageDigest.isEqual(
                    Base64.getDecoder().decode(candidate), Base64.getDecoder().decode(account.hash));
            long now = System.currentTimeMillis();
            if (account != null && now < account.lockedUntil) {
                System.out.println("Login unsuccessful.");
                return true;
            }
            if (account != null && account.lockedUntil != 0) {
                account.failures = 0;
                account.lockedUntil = 0;
            }
            if (!correct) {
                if (account != null) {
                    account.failures++;
                    if (account.failures >= 3) account.lockedUntil = now + 60_000;
                    save();
                }
                System.out.println("Login unsuccessful.");
                return true;
            }
            account.failures = 0;
            account.lockedUntil = 0;
            save();
            current = account;
            System.out.println("Welcome, " + current.username + " (" + current.role + ").");
            return true;
        } finally {
            Arrays.fill(secret, '\0');
        }
    }

    static boolean teacher() {
        if (current != null && current.role.equals("TEACHER")) return true;
        System.out.println("Permission denied: teacher account required.");
        return false;
    }

    static void manageAccounts() throws IOException, GeneralSecurityException {
        if (!teacher()) return;
        String name = username();
        if (findAccount(name) != null) {
            System.out.println("Username already exists.");
            return;
        }
        int role = choice("Role: 1 Teacher, 2 Assistant: ", 1, 2);
        String roleName = "ASSISTANT";
        if (role == 1) roleName = "TEACHER";
        Account account = newAccount(name, roleName);
        accounts.add(account);
        save();
        System.out.println("Account saved.");
    }

    static void save() throws IOException {
        Properties properties = new Properties();
        properties.setProperty("version", "1");
        for (Account account : accounts) {
            properties.setProperty("user." + account.username, String.join("\t", account.role,
                    account.salt, account.hash, "" + account.failures, "" + account.lockedUntil));
        }
        for (Student student : students) {
            properties.setProperty("student." + student.id, student.name + "\t" + student.group);
        }
        for (Assessment assessment : assessments) {
            properties.setProperty("assessment." + assessment.id, assessment.title + "\t"
                    + assessment.group + "\t" + assessment.maximum);
        }
        for (Grade grade : grades) {
            properties.setProperty("grade." + grade.studentId + ":" + grade.assessmentId,
                    Double.toString(grade.mark));
        }
        Path temporary = Files.createTempFile(DATA, "tracker-", ".tmp");
        try {
            try (Writer writer = Files.newBufferedWriter(temporary)) {
                properties.store(writer, "CN4001 local private records - do not upload");
            }
            if (Files.exists(STORE)) {
                Files.copy(STORE, DATA.resolve("tracker.properties.bak"), StandardCopyOption.REPLACE_EXISTING);
            }
            Files.move(temporary, STORE, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    static void load() throws IOException {
        if (!Files.exists(STORE)) {
            if (Files.exists(DATA.resolve("tracker.properties.bak"))) throw new IOException();
            return;
        }
        Properties properties = new Properties();
        try (Reader reader = Files.newBufferedReader(STORE)) { properties.load(reader); }
        if (!"1".equals(properties.getProperty("version"))) throw new IOException();
        for (String key : properties.stringPropertyNames()) {
            String[] fields = properties.getProperty(key).split("\t", -1);
            if (key.startsWith("user.")) {
                String name = key.substring(5);
                if (fields.length != 5 || !validUsername(name)
                        || !(fields[0].equals("TEACHER") || fields[0].equals("ASSISTANT"))
                        || Base64.getDecoder().decode(fields[1]).length != 16
                        || Base64.getDecoder().decode(fields[2]).length != 32) throw new IOException();
                Account account = new Account(name, fields[0], fields[1], fields[2]);
                account.failures = Integer.parseInt(fields[3]);
                account.lockedUntil = Long.parseLong(fields[4]);
                if (account.failures < 0 || account.failures > 3 || account.lockedUntil < 0
                        || (account.failures == 3) != (account.lockedUntil > 0)) throw new IOException();
                accounts.add(account);
            } else if (key.startsWith("student.")) {
                String id = key.substring(8);
                if (fields.length != 2 || !validId(id) || !validText(fields[0], 100)
                        || !validName(fields[0]) || !validText(fields[1], 50)) throw new IOException();
                if (findStudent(id) != null) throw new IOException();
                students.add(new Student(id, fields[0], fields[1]));
            } else if (key.startsWith("assessment.")) {
                String id = key.substring(11);
                if (fields.length != 3 || !validId(id) || !validText(fields[0], 100)
                        || !validText(fields[1], 50)) throw new IOException();
                double maximum = Double.parseDouble(fields[2]);
                if (!Double.isFinite(maximum) || maximum <= 0 || maximum > 1_000_000) throw new IOException();
                if (findAssessment(id) != null) throw new IOException();
                assessments.add(new Assessment(id, fields[0], fields[1], maximum));
            } else if (key.startsWith("grade.")) {
                double value = Double.parseDouble(properties.getProperty(key));
                if (!Double.isFinite(value) || value < 0) throw new IOException();
                String[] ids = key.substring(6).split(":", -1);
                if (ids.length != 2 || findGrade(ids[0], ids[1]) != null) throw new IOException();
                grades.add(new Grade(ids[0], ids[1], value));
            } else if (!key.equals("version")) throw new IOException();
        }
        boolean hasTeacher = false;
        for (Account account : accounts) {
            if (account.role.equals("TEACHER")) hasTeacher = true;
        }
        if (!hasTeacher) throw new IOException();
        for (Grade grade : grades) {
            Student student = findStudent(grade.studentId);
            Assessment assessment = findAssessment(grade.assessmentId);
            if (student == null || assessment == null || !student.group.equals(assessment.group)
                    || grade.mark > assessment.maximum) throw new IOException();
        }
    }
    static Account findAccount(String username) {
        for (Account account : accounts) {
            if (account.username.equals(username)) return account;
        }
        return null;
    }
    // NOTE: End of Hazem's work.

    // NOTE: Start of Sweillem's work.
    static class Student {
        String id, name, group;

        Student(String id, String name, String group) {
            this.id = id;
            this.name = name;
            this.group = group;
        }
    }

    static class Assessment {
        String id, title, group;
        double maximum;

        Assessment(String id, String title, String group, double maximum) {
            this.id = id;
            this.title = title;
            this.group = group;
            this.maximum = maximum;
        }
    }

    static void studentMenu() throws IOException {
        int option = choice("1 Add student, 2 Find students / inspect group: ", 1, 2);
        if (option == 2) {
            String query = line("ID, name or group (blank lists all): ").trim().toLowerCase(Locale.ROOT);
            int count = 0;
            for (Student student : students) {
                String searchable = student.id + " " + student.name + " " + student.group;
                if (searchable.toLowerCase(Locale.ROOT).contains(query)) {
                    showStudent(student);
                    count++;
                }
            }
            System.out.println(count + " student(s) found.");
            return;
        }
        if (!teacher()) return;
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
        students.add(student);
        save();
        System.out.println("Student saved.");
    }

    static void assessmentMenu() throws IOException {
        int option = choice("1 Create assessment, 2 List assessments: ", 1, 2);
        if (option == 2) {
            for (Assessment assessment : assessments) showAssessment(assessment);
            System.out.println(assessments.size() + " assessment(s).");
            return;
        }
        if (!teacher()) return;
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
        assessments.add(assessment);
        save();
        System.out.println("Assessment saved.");
    }

    static void showStudent(Student student) {
        System.out.println("Student: " + student.id + " | " + student.name + " | Group " + student.group);
    }

    static void showAssessment(Assessment assessment) {
        System.out.printf(Locale.ROOT, "Assessment: %s | %s | Group %s | Maximum %.2f%n",
                assessment.id, assessment.title, assessment.group, assessment.maximum);
    }
    static Student findStudent(String id) {
        for (Student student : students) {
            if (student.id.equals(id)) return student;
        }
        return null;
    }

    static Assessment findAssessment(String id) {
        for (Assessment assessment : assessments) {
            if (assessment.id.equals(id)) return assessment;
        }
        return null;
    }
    // NOTE: End of Sweillem's work.

    // NOTE: Start of Hamza's work.
    static class Grade {
        String studentId, assessmentId;
        double mark;

        Grade(String studentId, String assessmentId, double mark) {
            this.studentId = studentId;
            this.assessmentId = assessmentId;
            this.mark = mark;
        }
    }

    static Grade findGrade(String studentId, String assessmentId) {
        for (Grade grade : grades) {
            if (grade.studentId.equals(studentId) && grade.assessmentId.equals(assessmentId)) {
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
        if (!student.group.equals(assessment.group)) {
            System.out.println("Assessment does not belong to the student's group.");
            return;
        }
        Grade previous = findGrade(student.id, assessment.id);
        if (previous != null && !teacher()) return;
        showStudent(student);
        showAssessment(assessment);
        if (previous == null) {
            System.out.println("Previous mark: Not entered");
        } else {
            System.out.println("Previous mark: " + previous.mark);
        }
        double value = mark("New mark: ", assessment.maximum, true);
        String question = "Save this grade?";
        if (previous != null) question = "Confirm correction of the existing grade?";
        if (!confirm(question)) return;
        if (previous == null) {
            grades.add(new Grade(student.id, assessment.id, value));
        } else {
            previous.mark = value;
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
        List<Student> group = new ArrayList<>();
        for (Student student : students) {
            if (student.group.equals(assessment.group)) group.add(student);
        }
        int missing = printMissing(group, assessment.id, 0, group.size());
        System.out.println("Missing: " + missing + " of " + group.size() + " enrolled student(s).");
    }

    static int printMissing(List<Student> group, String assessmentId, int start, int end) {
        if (start >= end) return 0;
        if (end - start == 1) {
            Student student = group.get(start);
            if (findGrade(student.id, assessmentId) == null) {
                showStudent(student);
                System.out.println("  Not entered");
                return 1;
            }
            return 0;
        }
        int middle = start + (end - start) / 2;
        return printMissing(group, assessmentId, start, middle)
                + printMissing(group, assessmentId, middle, end);
    }

    static void studentReport() {
        Student student = findStudent(identifier("Student ID: "));
        if (student == null) {
            System.out.println("Student not found.");
            return;
        }
        showStudent(student);
        int recorded = 0, missing = 0;
        for (Assessment assessment : assessments) {
            if (!student.group.equals(assessment.group)) continue;
            Grade grade = findGrade(student.id, assessment.id);
            if (grade == null) {
                System.out.println(assessment.id + " | " + assessment.title + " | Not entered");
                missing++;
            } else {
                System.out.printf(Locale.ROOT, "%s | %s | %.2f / %.2f | %.2f%%%n",
                        assessment.id, assessment.title, grade.mark, assessment.maximum,
                        grade.mark / assessment.maximum * 100);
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
            Files.createDirectories(DATA);
            try (FileChannel channel = FileChannel.open(DATA.resolve("tracker.lock"),
                    StandardOpenOption.CREATE, StandardOpenOption.WRITE);
                 FileLock lock = channel.tryLock()) {
                if (lock == null) {
                    System.out.println("The tracker is already open. Close the other instance first.");
                    return;
                }
                load();
                if (accounts.isEmpty()) setup();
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

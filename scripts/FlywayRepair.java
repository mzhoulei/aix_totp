import org.flywaydb.core.Flyway;

/**
 * One-off repair for a local database that already applied an older V1__init.sql.
 * It only updates flyway_schema_history checksums; it does not change table structure.
 *
 * Usage (PowerShell):
 *   java -cp (Get-Content local/classpath.txt -Raw) scripts/FlywayRepair.java
 */
public class FlywayRepair {
    public static void main(String[] args) {
        String url = required("DB_URL");
        String user = required("DB_USER");
        String password = required("DB_PASSWORD");

        Flyway.configure()
                .dataSource(url, user, password)
                .locations("classpath:db/migration")
                .load()
                .repair();

        System.out.println("Flyway repair 完成。请重新启动应用，V2 迁移会自动应用。");
    }

    private static String required(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException("请先设置环境变量 " + name);
        }
        return value;
    }
}

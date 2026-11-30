//! Журнал hook.dll. Включается переменной `VPNSPLIT_LOG` с путём к файлу.
//!
//! Без переменной не делает ничего и не стоит ничего. Ошибки записи
//! молча игнорируются: процесс в песочнице писать файлы не может, и это
//! не повод мешать приложению.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use vpnsplit_core::hook::LOG_ENV;

static PATH: OnceLock<Option<PathBuf>> = OnceLock::new();
static LOCK: Mutex<()> = Mutex::new(());

/// Предел размера журнала. Дойдя до него, файл переименовывается в `.1`
/// (прежний `.1` пропадает) и журнал начинается заново: болтливый процесс,
/// запущенный с `--log` и забытый, иначе съел бы диск.
const LIMIT: u64 = 10 << 20;

pub fn open() {
    PATH.get_or_init(|| std::env::var_os(LOG_ENV).map(PathBuf::from));
}

pub fn write(message: &str) {
    let Some(Some(path)) = PATH.get() else {
        return;
    };
    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_default();
    let line = format!("pid {:>6} {exe:<16} {message}\n", std::process::id());

    let _guard = LOCK.lock();
    append(path, line.as_bytes(), LIMIT);
}

/// Дописывает строку с учётом предела `limit`.
///
/// Несколько процессов пишут в один файл: каждая строка — одна запись
/// в режиме append, так строки не перемешиваются. Замок `LOCK` — только
/// внутри процесса, поэтому два процесса изредка могут переименовать файл
/// дважды подряд, и часть старых строк пропадёт; для отладочного журнала
/// это приемлемо. Если переименовать не удалось (файл держит кто-то без
/// разрешения на удаление), пишем дальше в тот же файл, но не больше
/// двух пределов — дальше молчим, а не растём без конца.
fn append(path: &Path, line: &[u8], limit: u64) {
    let open = || std::fs::OpenOptions::new().create(true).append(true).open(path);
    let Ok(mut file) = open() else {
        return;
    };
    let mut size = file.metadata().map(|m| m.len()).unwrap_or(0);
    if size >= limit {
        drop(file);
        let _ = std::fs::rename(path, rotated(path));
        let Ok(again) = open() else {
            return;
        };
        file = again;
        size = file.metadata().map(|m| m.len()).unwrap_or(0);
    }
    if size < limit.saturating_mul(2) {
        let _ = file.write_all(line);
    }
}

/// `путь.1` — предыдущий журнал.
fn rotated(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".1");
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("vpnsplit-hooklog-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(rotated(&path));
        path
    }

    #[test]
    fn log_rotates_at_the_limit() {
        let path = scratch("rotate");
        for _ in 0..10 {
            append(&path, b"0123456789\n", 50);
        }
        let current = std::fs::metadata(&path).unwrap().len();
        let previous = std::fs::metadata(rotated(&path)).unwrap().len();
        assert!(current < 50 + 11, "текущий {current}");
        assert!(previous >= 50, "прежний {previous}");
        assert_eq!(current + previous, 110);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(rotated(&path));
    }

    #[test]
    fn log_stops_when_rotation_is_impossible() {
        // Каталог на месте `.1`: переименование не удаётся, и файл не
        // должен расти дальше двух пределов.
        let path = scratch("stuck");
        let _ = std::fs::remove_dir(rotated(&path));
        std::fs::create_dir(rotated(&path)).unwrap();
        for _ in 0..100 {
            append(&path, b"0123456789\n", 50);
        }
        let size = std::fs::metadata(&path).unwrap().len();
        assert!(size < 100 + 11, "размер {size}");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(rotated(&path));
    }
}

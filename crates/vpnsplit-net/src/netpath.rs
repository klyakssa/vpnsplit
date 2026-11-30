//! Сетевые пути: служба их не открывает.
//!
//! Служба работает от имени SYSTEM. Откройте она файл `\\сервер\общая\x.exe`
//! — Windows представилась бы этому серверу учётной записью компьютера, а
//! в домене такой вход можно переслать дальше (NTLM relay) и получить права
//! этого компьютера на других. Правило с таким путём мог бы написать любой
//! пользователь, и обращение повторялось бы при каждом старте и каждой
//! правке списка. Плюс к тому, пока SMB ждёт ответа сервера, держались бы
//! замки службы.
//!
//! Поэтому всё, что служба делает с файлом программы из списка (знак
//! приложения для фильтров WFP, проверка «есть ли файл», поиск настоящего
//! файла), сначала спрашивает здесь, не ведёт ли путь на другой компьютер.
//! Сетевым считается:
//! - путь, написанный как сетевой: `\\сервер\…`, `\\?\UNC\…`, `\??\UNC\…`,
//!   WebDAV (`\\сервер@SSL@443\…`) и вообще всё, что начинается с двух
//!   косых и не ведёт ни на букву диска, ни на локальный том по номеру
//!   (`\\?\Volume{…}\…`): например, `\\?\GLOBALROOT\…` — локальное там
//!   редко, а отличить его без обращения нельзя;
//! - путь через букву диска, за которой стоит сетевой диск (видно по
//!   назначению буквы, без обращения к серверу) или `subst` на такой путь;
//! - путь, который по дороге проходит через символическую ссылку или точку
//!   соединения на что-то из перечисленного. Ссылки читаются, но не
//!   проходятся: точку соединения в своём профиле любой пользователь
//!   ставит без прав, а символическую ссылку — в режиме разработчика;
//! - путь, о котором не разобрать, куда он ведёт: ссылку не прочесть,
//!   на часть пути не дали посмотреть (запрет, поставленный хозяином
//!   каталога, — а пройти через неё Windows бы смогла), цель ссылки —
//!   имя диспетчера объектов (`\RPC Control\…`, `\Device\Mup\…`) или путь
//!   `\\?\…` с `..`, который Windows по строке не сводит.
//!
//! Нет носителя, том заперт BitLocker, файл как раз удаляется — это о
//! сети ничего не говорит: такой путь не открывается, но и сетевым не
//! называется.
//!
//! Каталог по дороге можно подменить ссылкой в любой момент, причём
//! сколько угодно раз: служба смотрит на файлы программ при каждом
//! сохранении списка, каждой новой выученной программе, каждом пересмотре
//! kill-switch. Поэтому ничего здесь не открывается по написанному пути и
//! ни одна ссылка не проходится — ни при проходе, ни при открытии самого
//! файла. Каждая часть пути открывается заново по имени ядра
//! (`\Device\HarddiskVolume3\…`, без `\??\C:`, тоже ссылки) вызовом
//! `NtOpenFile` с `OBJ_DONT_REPARSE`. С этим признаком Windows не проходит
//! ни точку соединения, ни символическую ссылку — ни файловую, ни
//! диспетчера объектов, — а отказывает (`STATUS_REPARSE_POINT_ENCOUNTERED`).
//! Последняя часть имени открывается сама, даже если она ссылка
//! (`FILE_OPEN_REPARSE_POINT`), и цель ссылки читается с того же
//! дескриптора. Каталог, проверенный шагом раньше и подменённый ссылкой
//! к следующему шагу или к открытию файла, даёт отказ, а не обращение к
//! серверу. Сам файл открывает только [`open_local`]: проход отдаёт путь,
//! где не осталось ни ссылок, ни подстановок дисков, и он открывается
//! одним вызовом. Проверено на Windows 10 19045 (тесты
//! `a_junction_is_not_passed_when_opening`,
//! `a_folder_swapped_for_a_junction_mid_walk_is_not_passed`).

use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf, Prefix};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{NtOpenFile, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT};
use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, NTSTATUS, STATUS_ACCESS_DENIED, STATUS_NOT_A_DIRECTORY, STATUS_NO_SUCH_FILE,
    STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
    STATUS_REPARSE_POINT_ENCOUNTERED, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    FileAttributeTagInfo, GetFileInformationByHandleEx, GetFinalPathNameByHandleW, GetFullPathNameW,
    QueryDosDeviceW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_NAME_NORMALIZED,
    FILE_NAME_OPENED, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    SYNCHRONIZE, VOLUME_NAME_DOS, VOLUME_NAME_NT,
};
use windows_sys::Win32::System::Kernel::{OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE};
use windows_sys::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK};

/// Сколько ссылок и подстановок диска пройти, прежде чем сдаться. Windows
/// сама сдаётся на 63 точках повторного разбора; нам столько не нужно, а
/// длинная цепочка — уже повод не трогать путь.
const MAX_HOPS: usize = 16;

/// Путь **написан** как сетевой (см. описание модуля). Только по строке,
/// без обращений к системе: годится и там, где ждать нельзя.
pub fn is_network(path: &Path) -> bool {
    let text = path.to_string_lossy().replace('/', "\\");
    let device = ["\\\\?\\", "\\\\.\\", "\\??\\"].iter().find_map(|prefix| strip_prefix_ci(&text, prefix));
    match device {
        // `\\?\C:\…` — тот же локальный путь, только без разбора Win32;
        // `\\?\Volume{…}\…` — локальный том по номеру: так выглядит цель
        // тома, подключённого в папку, а у сетевых папок таких номеров нет.
        Some(rest) => drive_of(rest).is_none() && !is_volume_name(rest),
        None => text.starts_with("\\\\"),
    }
}

/// `Volume{` в начале строки — номер локального тома.
fn is_volume_name(text: &str) -> bool {
    strip_prefix_ci(text, "volume{").is_some()
}

/// Ведёт ли путь на другой компьютер — по написанию, по назначению буквы
/// диска или через ссылку по дороге. Ссылки не проходятся: части пути
/// открываются по одной, только ради сведений о них, и только на
/// локальном томе (см. описание модуля).
///
/// `true` и тогда, когда разобраться не вышло (ссылку не прочесть,
/// цепочка слишком длинная): такой путь служба тоже не трогает. `false` —
/// и когда путь не открыть по причине, к сети не относящейся (нет
/// носителя, том заперт).
pub fn reaches_network(path: &Path) -> bool {
    walk(path, 0, &look, &drive_target) == Walk::Network
}

/// Почему файл не открыт.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Путь ведёт на другой компьютер — или не разобрать, куда ведёт
    /// (см. описание модуля). Такой файл служба не открывает, но и не
    /// считает пропавшим.
    Network,
    /// Файла нет.
    Missing,
    /// Открыть не вышло по другой причине: неполный путь, необычное имя,
    /// нет носителя, том заперт, файл удаляется. Что файла нет, отсюда не
    /// следует.
    Failed(String),
}

/// Открытый файл программы: дескриптор без права чтения, только для
/// сведений о нём. Закрывается сам.
pub struct LocalFile(HANDLE);

impl LocalFile {
    /// Привычное имя файла (`\\?\C:\…`), полными именами вместо коротких
    /// 8.3 и в том регистре, в каком оно лежит на диске. То же, что дал бы
    /// `std::fs::canonicalize`, но без второго открытия по пути.
    pub fn dos_name(&self) -> Option<PathBuf> {
        final_name(self.0, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS).map(PathBuf::from)
    }

    /// Имя ядра (`\Device\HarddiskVolume3\…`) — в том написании, каким
    /// файл открыт: так его берёт `FwpmGetAppIdFromFileName0` для знака
    /// приложения WFP.
    pub fn kernel_name(&self) -> Option<String> {
        final_name(self.0, FILE_NAME_OPENED | VOLUME_NAME_NT)
    }
}

impl Drop for LocalFile {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

/// Открывает файл программы так, чтобы обращения к другому компьютеру не
/// было ни при каком раскладе (см. описание модуля): проход по пути без
/// прохождения ссылок, затем одно открытие по имени ядра с
/// `OBJ_DONT_REPARSE`. Ссылка, появившаяся между ними, даёт
/// [`Refusal::Network`], а не обращение.
pub fn open_local(path: &Path) -> Result<LocalFile, Refusal> {
    let place = match walk(path, 0, &look, &drive_target) {
        Walk::Network => return Err(Refusal::Network),
        Walk::Missing => return Err(Refusal::Missing),
        Walk::Partial => return Err(Refusal::Failed("путь неполный".to_owned())),
        Walk::Failed(why) => return Err(Refusal::Failed(why)),
        Walk::Local(place) => place,
    };
    let Some(name) = kernel_name(&place, &drive_target, &dos_device) else {
        return Err(Refusal::Failed(format!("{}: не перевести в имя ядра", place.display())));
    };
    open_kernel(&name)
}

/// Файла по пути нет — и это видно без обращения к другим компьютерам.
/// Сетевой и сомнительный путь пропавшим не считается: служба его не
/// проверяет и потому не забывает.
pub fn gone(path: &Path) -> bool {
    matches!(open_local(path), Err(Refusal::Missing))
}

/// Имя ядра для пути, **написанного** как сетевая папка: `\\сервер\общая\…`,
/// `\\?\UNC\сервер\общая\…` → `\device\mup\сервер\общая\…`. Строится по
/// строке, без обращения к серверу: так знак приложения WFP можно получить
/// для правила администратора на сетевую программу, не открывая её
/// (`FwpmGetAppIdFromFileName0` открыл бы).
///
/// `None` для всего, что так просто не перевести: WebDAV (`сервер@SSL`,
/// `DavWWWRoot`) идёт своим перенаправителем, `\\?\GLOBALROOT\…` и прочие
/// устройства — не сетевые папки, а сетевая буква диска — не написанный
/// UNC; путь с `.`, `..`, пустыми частями или точкой и пробелом в конце
/// части Windows сначала переписала бы, и угадывать как — незачем.
pub fn unc_kernel_name(path: &Path) -> Option<String> {
    let text = path.to_string_lossy();
    let rest = match [r"\\?\UNC\", r"\??\UNC\"].iter().find_map(|prefix| strip_prefix_ci(&text, prefix)) {
        // Без разбора Win32: косая `/` здесь — часть имени, а не разделитель.
        Some(rest) if rest.contains('/') => return None,
        Some(rest) => rest.to_owned(),
        None => {
            let text = text.replace('/', "\\");
            match strip_prefix_ci(&text, r"\\.\UNC\") {
                Some(rest) => rest.to_owned(),
                None => {
                    let rest = text.strip_prefix(r"\\")?;
                    if rest.starts_with(r"?\") || rest.starts_with(r".\") {
                        return None;
                    }
                    rest.to_owned()
                }
            }
        }
    };
    let parts: Vec<&str> = rest.split('\\').collect();
    // Сервер, общая папка и хотя бы файл.
    if parts.len() < 3 {
        return None;
    }
    let odd = |part: &&str| part.is_empty() || part.ends_with('.') || part.ends_with(' ');
    if parts.iter().any(odd) || parts[0].contains('@') || parts[1].eq_ignore_ascii_case("DavWWWRoot") {
        return None;
    }
    Some(format!(r"\device\mup\{}", parts.join("\\")))
}

/// Что лежит по пути, если смотреть на него самого, а не туда, куда он
/// ведёт.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Look {
    /// Нет такого: дальше этого места открыть файл не выйдет и у Windows.
    Missing,
    /// Посмотреть не дали: запрет (сама Windows пройти через это место,
    /// может быть, и сумеет: SYSTEM проходит каталоги без права их читать)
    /// или ссылка выше по пути, появившаяся уже после того, как это место
    /// проверено. Значит, куда ведёт путь, неизвестно.
    Unknown,
    /// Открыть не вышло по причине, к ссылкам и сети не относящейся: нет
    /// носителя, том заперт BitLocker, файл удаляется. Не открыть такое
    /// место и Windows.
    Failed(String),
    Plain,
    /// Символическая ссылка или точка соединения; `None` — куда ведёт,
    /// прочесть не вышло.
    Link(Option<Lead>),
}

/// Цель ссылки — как она в ней записана.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Lead {
    /// Точка соединения или символическая ссылка с полной целью: путь
    /// (`\??\C:\…`, `\??\UNC\…`) или имя диспетчера объектов.
    Absolute(PathBuf),
    /// Относительная символическая ссылка (`SYMLINK_FLAG_RELATIVE`): от
    /// своего каталога, а с `\` в начале — от корня своего тома.
    Relative(PathBuf),
}

/// Смотрит на последнюю часть пути, не проходя ни её, ни части выше (см.
/// описание модуля). Части выше уже проверены, но с тех пор любую могли
/// подменить ссылкой — тогда отказ, а не обращение по ссылке.
fn look(path: &Path) -> Look {
    // Имя ядра — заново на каждый шаг: назначение буквы могли сменить.
    let Some(name) = kernel_name(path, &drive_target, &dos_device) else { return Look::Unknown };
    let file = match open_nt(&name, FILE_OPEN_REPARSE_POINT) {
        Ok(handle) => LocalFile(handle),
        Err(status) if is_not_found(status) => return Look::Missing,
        Err(STATUS_ACCESS_DENIED | STATUS_REPARSE_POINT_ENCOUNTERED) => return Look::Unknown,
        Err(status) => return Look::Failed(format!("{} не открыть: код 0x{:08X}", path.display(), status as u32)),
    };
    let mut info = FILE_ATTRIBUTE_TAG_INFO { FileAttributes: 0, ReparseTag: 0 };
    let read = unsafe {
        GetFileInformationByHandleEx(
            file.0,
            FileAttributeTagInfo,
            (&mut info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    if read == 0 {
        return Look::Unknown;
    }
    // Ссылки — «суррогаты имени»: точка соединения и символическая ссылка
    // (их Windows проходит, открывая путь), а также чужие, которых здесь
    // не разобрать. Прочие метки (сжатие, файлы из облака) пути не меняют.
    const NAME_SURROGATE: u32 = 0x2000_0000;
    if info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 || info.ReparseTag & NAME_SURROGATE == 0 {
        return Look::Plain;
    }
    Look::Link(read_lead(&file))
}

/// «Нет такого файла», «нет такого пути» и «часть пути — не каталог»:
/// остальные отказы о том, есть ли там что-то, не говорят.
fn is_not_found(status: NTSTATUS) -> bool {
    matches!(
        status,
        STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND | STATUS_NO_SUCH_FILE | STATUS_NOT_A_DIRECTORY
    )
}

/// Цель ссылки, открытой самой (`FILE_OPEN_REPARSE_POINT`), — с её
/// дескриптора, а не повторным открытием по пути.
fn read_lead(file: &LocalFile) -> Option<Lead> {
    const FSCTL_GET_REPARSE_POINT: u32 = 0x0009_00A8;
    const MAXIMUM_REPARSE_DATA_BUFFER_SIZE: usize = 16 * 1024;
    let mut buffer = vec![0u8; MAXIMUM_REPARSE_DATA_BUFFER_SIZE];
    let mut returned = 0u32;
    let done = unsafe {
        DeviceIoControl(
            file.0,
            FSCTL_GET_REPARSE_POINT,
            std::ptr::null(),
            0,
            buffer.as_mut_ptr().cast(),
            buffer.len() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if done == 0 {
        return None;
    }
    buffer.truncate(returned as usize);
    lead_of(&buffer)
}

/// Разбор `REPARSE_DATA_BUFFER`: точка соединения или символическая
/// ссылка, имя подстановки как есть. Прочие метки — `None`.
fn lead_of(data: &[u8]) -> Option<Lead> {
    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
    const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
    const SYMLINK_FLAG_RELATIVE: u32 = 1;
    let u16_at = |at: usize| data.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize);
    let u32_at = |at: usize| data.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    // Заголовок — 8 байт, затем смещение и длина имени подстановки; у
    // символической ссылки после имён ещё признаки, и имена начинаются
    // дальше.
    let (names, relative) = match u32_at(0)? {
        IO_REPARSE_TAG_MOUNT_POINT => (16, false),
        IO_REPARSE_TAG_SYMLINK => (20, u32_at(16)? & SYMLINK_FLAG_RELATIVE != 0),
        _ => return None,
    };
    let (offset, length) = (u16_at(8)?, u16_at(10)?);
    if length == 0 || length % 2 != 0 {
        return None;
    }
    let bytes = data.get(names + offset..names + offset + length)?;
    let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
    let target = PathBuf::from(std::ffi::OsString::from_wide(&units));
    Some(if relative { Lead::Relative(target) } else { Lead::Absolute(target) })
}

/// Назначение имени у диспетчера объектов (`C:` → `\Device\HarddiskVolume3`,
/// `Volume{…}` → то же). Это справка у самой Windows, к серверу она не
/// обращается.
fn dos_device(name: &str) -> Option<String> {
    let name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut buffer = [0u16; 1024];
    let length = unsafe { QueryDosDeviceW(name.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) };
    if length == 0 {
        return None;
    }
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(0);
    Some(String::from_utf16_lossy(&buffer[..end]))
}

/// Куда назначена буква диска (`C` → `\Device\HarddiskVolume3`).
fn drive_target(letter: char) -> Option<String> {
    dos_device(&format!("{letter}:"))
}

/// Что стоит за буквой диска.
#[derive(Debug, PartialEq, Eq)]
enum Target {
    Local,
    Remote,
    /// `subst`: буква — псевдоним этого пути.
    Alias(PathBuf),
}

/// Разбор назначения буквы. Сетевой диск назначен на перенаправитель:
/// `\Device\LanmanRedirector\;Z:0000…\сервер\общая`, `\Device\Mup\;Z:…`,
/// у сторонних (WebDAV, общие папки виртуальных машин) — своё устройство,
/// но та же запись `\;буква:` внутри. По ней и узнаём, а известные
/// перенаправители — ещё и по имени.
fn classify_target(target: &str) -> Target {
    let lower = target.to_lowercase();
    const REMOTE: [&str; 6] = [
        r"\device\mup",
        r"\device\lanmanredirector",
        r"\device\webdavredirector",
        r"\device\rdpdr",
        r"\device\vboxminirdr",
        r"\device\hgfs",
    ];
    let starts = |device: &str| {
        lower.starts_with(device) && matches!(lower.as_bytes().get(device.len()), None | Some(b'\\'))
    };
    if REMOTE.iter().any(|device| starts(device)) || lower.contains(r"\;") {
        return Target::Remote;
    }
    if let Some(rest) = strip_prefix_ci(target, r"\??\") {
        // `subst Z: C:\dir` — `\??\C:\dir`; `subst Z: \\сервер\общая` —
        // `\??\UNC\сервер\общая`.
        return if drive_of(rest).is_some() { Target::Alias(PathBuf::from(rest)) } else { Target::Remote };
    }
    Target::Local
}

/// Чем кончился проход по пути.
#[derive(Debug, PartialEq, Eq)]
enum Walk {
    /// Ведёт на другой компьютер — или не разобрать, куда ведёт.
    Network,
    /// Неполный путь (`app.exe`, `\x`, `C:x`): служба искала бы его у
    /// себя, это ловит `rights::vet`.
    Partial,
    /// Части пути нет.
    Missing,
    /// Часть пути не открыть по причине, к сети не относящейся (см.
    /// [`Look::Failed`]).
    Failed(String),
    /// Тот же файл путём без ссылок и подстановок дисков: с буквой диска
    /// или по номеру тома, с корнем и без `.` и `..`.
    Local(PathBuf),
}

/// Сама проверка; файловая система и буквы дисков подставляются, чтобы
/// разбор можно было проверить без них.
fn walk(path: &Path, hops: usize, look: &dyn Fn(&Path) -> Look, drive: &dyn Fn(char) -> Option<String>) -> Walk {
    if hops > MAX_HOPS {
        return Walk::Network;
    }
    if is_network(path) {
        return Walk::Network;
    }
    // `\??\C:\…` Rust не считает полным путём, а Windows — считает.
    let text = path.to_string_lossy();
    if let Some(rest) = strip_prefix_ci(&text, r"\??\") {
        return walk(Path::new(&format!(r"\\?\{rest}")), hops, look, drive);
    }
    // Путь Win32 сначала переписывает сама Windows: сводит `.` и `..`,
    // срезает точки и пробелы в конце частей, `C:\x\CON` превращает в
    // устройство `\\.\CON`. Смотреть надо на то, что откроется.
    let full = win32_full(path);
    let path = full.as_deref().unwrap_or(path);
    if full.is_some() && is_network(path) {
        return Walk::Network;
    }
    // `\\?\…` Windows не переписывает: `\\?\C:\я\j\..\app.exe` проходит
    // через `j`, прежде чем подняться обратно. Свести `..` по строке
    // значило бы не увидеть, куда ведёт `j`.
    let verbatim = matches!(path.components().next(), Some(Component::Prefix(prefix)) if prefix.kind().is_verbatim());
    if verbatim && path.components().any(|part| matches!(part, Component::CurDir | Component::ParentDir)) {
        return Walk::Network;
    }
    let parts = lexical(path);
    // Только полный путь — с буквой диска или по номеру тома: неполный
    // служба искала бы у себя (это ловит `rights::vet`), а о прочих видах
    // сказал `is_network`.
    let letter = match parts.first() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => Some((letter as char).to_ascii_uppercase()),
            Prefix::DeviceNS(name) => match drive_of(&name.to_string_lossy()) {
                Some(letter) => Some(letter.to_ascii_uppercase()),
                // `\\.\Volume{…}\…` — тот же локальный том по номеру, что и
                // `\\?\Volume{…}\…`, только с разбором Win32.
                None if is_volume_name(&name.to_string_lossy()) => None,
                None => return Walk::Network,
            },
            Prefix::Verbatim(name) if is_volume_name(&name.to_string_lossy()) => None,
            _ => return Walk::Network,
        },
        _ => return Walk::Partial,
    };
    if !matches!(parts.get(1), Some(Component::RootDir)) {
        return Walk::Partial;
    }
    let rest = |from: usize| parts[from..].iter().collect::<PathBuf>();
    if let Some(target) = letter.and_then(drive) {
        match classify_target(&target) {
            Target::Remote => return Walk::Network,
            Target::Alias(base) => return walk(&base.join(rest(2)), hops + 1, look, drive),
            Target::Local => {}
        }
    }
    let mut prefix = PathBuf::new();
    for (index, part) in parts.iter().enumerate() {
        prefix.push(part);
        if index < 2 {
            continue;
        }
        match look(&prefix) {
            Look::Missing => return Walk::Missing,
            Look::Failed(why) => return Walk::Failed(why),
            Look::Plain => {}
            Look::Unknown | Look::Link(None) => return Walk::Network,
            Look::Link(Some(lead)) => {
                let Some(base) = prefix.parent().and_then(|dir| link_base(dir, lead)) else {
                    return Walk::Network;
                };
                return walk(&base.join(rest(index + 1)), hops + 1, look, drive);
            }
        }
    }
    Walk::Local(prefix)
}

/// Куда ведёт ссылка, лежащая в каталоге `dir`. `None` — цель сомнительна.
///
/// Годятся: полный путь с буквой диска (`C:\…`, `\??\C:\…`), локальный
/// том по номеру (`\??\Volume{…}\…`), сетевой путь (о нём скажет
/// следующий шаг) и цель относительной символической ссылки. Не годится
/// полная цель с корнем, но без диска: `\RPC Control\…`, `\GLOBAL??\UNC\…`,
/// `\Device\Mup\…`. Это имя диспетчера объектов, а не путь Win32, и
/// приклеенное к букве диска оно выглядело бы пропавшим локальным путём.
/// На деле же такая точка соединения (её любой ставит без прав на свою
/// папку) ведёт через символическую ссылку диспетчера объектов куда
/// угодно, хоть на `\??\UNC\сервер\…`. А вот у относительной
/// символической ссылки `\Games` — путь от корня её собственного тома
/// (`mklink /D игры \Games` пишет его так), и Windows ведёт её туда же.
fn link_base(dir: &Path, lead: Lead) -> Option<PathBuf> {
    let (target, relative) = match lead {
        Lead::Absolute(target) => (target, false),
        Lead::Relative(target) => (target, true),
    };
    let text = target.to_string_lossy();
    if is_network(&target) || (!relative && strip_prefix_ci(&text, r"\??\").is_some()) {
        return Some(target);
    }
    // Относительная ссылка считается от своего каталога, с `\` в начале —
    // от корня тома этого каталога (буква диска или номер тома с корнем).
    let mut parts: Vec<Component> = match target.components().next()? {
        // `C:x` — относительно текущего каталога диска, а у службы он свой.
        Component::Prefix(_) if !relative => return target.is_absolute().then_some(target),
        Component::Normal(_) | Component::CurDir | Component::ParentDir if relative => dir.components().collect(),
        Component::RootDir if relative => dir.components().take(2).collect(),
        _ => return None,
    };
    // `..` в относительной ссылке Windows сводит сама — даже если путь до
    // ссылки был `\\?\…`. Выше корня `..` не поднимается.
    for part in target.components() {
        match part {
            Component::CurDir | Component::RootDir => {}
            Component::ParentDir => {
                if matches!(parts.last(), Some(Component::Normal(_))) {
                    parts.pop();
                }
            }
            Component::Normal(_) => parts.push(part),
            Component::Prefix(_) => return None,
        }
    }
    Some(parts.iter().collect())
}

/// Путь так, как его перепишет Windows, прежде чем открыть (`GetFullPathNameW`
/// — только работа со строкой, без обращений к диску). Только для полных
/// путей Win32 с буквой диска и для `\\.\…`: неполный зависел бы от
/// текущего каталога, а `\\?\…` Windows не переписывает.
fn win32_full(path: &Path) -> Option<PathBuf> {
    let mut parts = path.components();
    match parts.next()? {
        Component::Prefix(prefix) => match prefix.kind() {
            Prefix::Disk(_) if parts.next() == Some(Component::RootDir) => {}
            Prefix::DeviceNS(_) => {}
            _ => return None,
        },
        _ => return None,
    }
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut buffer = vec![0u16; 512];
    loop {
        let length = unsafe {
            GetFullPathNameW(wide.as_ptr(), buffer.len() as u32, buffer.as_mut_ptr(), std::ptr::null_mut())
        } as usize;
        if length == 0 {
            return None;
        }
        if length < buffer.len() {
            return Some(PathBuf::from(String::from_utf16(&buffer[..length]).ok()?));
        }
        buffer.resize(length, 0);
    }
}

/// Части пути без `.` и с `..`, съевшими своё: так путь разбирает и Windows,
/// прежде чем открыть. Выше корня `..` не поднимается.
fn lexical(path: &Path) -> Vec<Component<'_>> {
    let mut parts: Vec<Component> = Vec::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(parts.last(), Some(Component::Normal(_))) {
                    parts.pop();
                }
            }
            other => parts.push(other),
        }
    }
    parts
}

/// Имя ядра для пути, который отдал проход (`Walk::Local`): буква диска
/// или номер тома заменяются устройством, на которое они назначены. Сами
/// `C:` и `Volume{…}` — символические ссылки диспетчера объектов, и
/// открытие с `OBJ_DONT_REPARSE` через них не прошло бы. Назначение
/// спрашивается заново: пока шёл проход, его могли сменить.
fn kernel_name(
    place: &Path,
    drive: &dyn Fn(char) -> Option<String>,
    volume: &dyn Fn(&str) -> Option<String>,
) -> Option<String> {
    let mut parts = place.components();
    let device = match parts.next()? {
        Component::Prefix(prefix) => match prefix.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => drive((letter as char).to_ascii_uppercase())?,
            Prefix::DeviceNS(name) | Prefix::Verbatim(name) if is_volume_name(&name.to_string_lossy()) => {
                volume(&name.to_string_lossy())?
            }
            Prefix::DeviceNS(name) => drive(drive_of(&name.to_string_lossy())?.to_ascii_uppercase())?,
            _ => return None,
        },
        _ => return None,
    };
    // Только устройство тома: сетевое, подстановка и всё прочее за время
    // прохода появиться не должно было.
    if strip_prefix_ci(&device, r"\Device\").is_none() || classify_target(&device) != Target::Local {
        return None;
    }
    if parts.next() != Some(Component::RootDir) {
        return None;
    }
    let mut name = device.trim_end_matches('\\').to_owned();
    let mut any = false;
    for part in parts {
        let Component::Normal(part) = part else { return None };
        name.push('\\');
        name.push_str(part.to_str()?);
        any = true;
    }
    if !any {
        name.push('\\');
    }
    Some(name)
}

/// Одно открытие по имени ядра, ни одной ссылки по дороге.
fn open_kernel(name: &str) -> Result<LocalFile, Refusal> {
    match open_nt(name, 0) {
        Ok(handle) => Ok(LocalFile(handle)),
        Err(status) if is_not_found(status) => Err(Refusal::Missing),
        // Каталог по дороге стал ссылкой уже после прохода.
        Err(STATUS_REPARSE_POINT_ENCOUNTERED) => Err(Refusal::Network),
        Err(other) => Err(Refusal::Failed(format!("файл не открыть: код 0x{:08X}", other as u32))),
    }
}

/// `NtOpenFile` по имени ядра с `OBJ_DONT_REPARSE`, только ради сведений
/// о файле; `options` — добавочные признаки открытия.
fn open_nt(name: &str, options: u32) -> Result<HANDLE, NTSTATUS> {
    let mut units: Vec<u16> = name.encode_utf16().collect();
    // Длиннее не записать в UNICODE_STRING; такого имени нет и у Windows.
    let bytes = u16::try_from(units.len() * 2).map_err(|_| STATUS_OBJECT_NAME_INVALID)?;
    let object = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: units.as_mut_ptr() };
    let attributes = OBJECT_ATTRIBUTES {
        Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: std::ptr::null_mut(),
        ObjectName: &object,
        Attributes: (OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE) as u32,
        SecurityDescriptor: std::ptr::null(),
        SecurityQualityOfService: std::ptr::null(),
    };
    let mut handle: HANDLE = std::ptr::null_mut();
    let mut status_block: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    let status: NTSTATUS = unsafe {
        NtOpenFile(
            &mut handle,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            &attributes,
            &mut status_block,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_SYNCHRONOUS_IO_NONALERT | options,
        )
    };
    if status == 0 {
        Ok(handle)
    } else {
        Err(status)
    }
}

/// Имя открытого файла (`GetFinalPathNameByHandleW`).
fn final_name(handle: HANDLE, flags: u32) -> Option<String> {
    let mut buffer = vec![0u16; 512];
    loop {
        let length =
            unsafe { GetFinalPathNameByHandleW(handle, buffer.as_mut_ptr(), buffer.len() as u32, flags) } as usize;
        if length == 0 {
            return None;
        }
        if length < buffer.len() {
            return String::from_utf16(&buffer[..length]).ok();
        }
        buffer.resize(length, 0);
    }
}

/// `C:` или `C:\…` в начале строки — буква диска.
fn drive_of(text: &str) -> Option<char> {
    let mut chars = text.chars();
    let letter = chars.next()?;
    if !letter.is_ascii_alphabetic() || chars.next()? != ':' {
        return None;
    }
    matches!(chars.next(), None | Some('\\') | Some('/')).then_some(letter)
}

fn strip_prefix_ci<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then(|| &text[prefix.len()..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn network_spellings_are_recognised() {
        for path in [
            r"\\server\share\x.exe",
            r"\\server@SSL@443\DavWWWRoot\x.exe",
            r"\\server@8080\share\x.exe",
            r"//server/share/x.exe",
            r"\\?\UNC\server\share\x.exe",
            r"\\?\unc\server\share\x.exe",
            r"\??\UNC\server\share\x.exe",
            r"\\.\UNC\server\share\x.exe",
            r"\\?\GLOBALROOT\Device\Mup\server\share\x.exe",
            r"\\127.0.0.1\c$\x.exe",
        ] {
            assert!(is_network(Path::new(path)), "{path}");
        }
        for path in [
            r"C:\Program Files\app.exe",
            r"c:/program files/app.exe",
            r"\\?\C:\Program Files\app.exe",
            r"\\.\C:\app.exe",
            r"\??\C:\app.exe",
            r"\\?\Volume{0b1c2d3e-0000-0000-0000-100000000000}\app.exe",
            r"app.exe",
            r"\Windows\app.exe",
        ] {
            assert!(!is_network(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn drive_targets_are_told_apart() {
        assert_eq!(classify_target(r"\Device\HarddiskVolume3"), Target::Local);
        assert_eq!(classify_target(r"\Device\LanmanRedirector\;Z:000000000001a2b3\server\share"), Target::Remote);
        assert_eq!(classify_target(r"\Device\Mup\;Z:000000000001a2b3\server\share"), Target::Remote);
        assert_eq!(classify_target(r"\Device\SomeVendorRdr\;Y:0000000000012345\host\share"), Target::Remote);
        assert_eq!(classify_target(r"\??\UNC\server\share"), Target::Remote);
        assert_eq!(classify_target(r"\??\C:\Games"), Target::Alias(PathBuf::from(r"C:\Games")));
        // Имя, которое только начинается так же, — другое устройство.
        assert_eq!(classify_target(r"\Device\Mupper"), Target::Local);
    }

    /// Подставная файловая система: путь со сложенным регистром → что там.
    struct Fake {
        links: HashMap<String, Option<Lead>>,
        missing: Vec<String>,
        unknown: Vec<String>,
        failed: Vec<String>,
        drives: HashMap<char, String>,
    }

    impl Fake {
        fn new() -> Fake {
            let mut drives = HashMap::new();
            drives.insert('C', r"\Device\HarddiskVolume3".to_owned());
            Fake { links: HashMap::new(), missing: Vec::new(), unknown: Vec::new(), failed: Vec::new(), drives }
        }

        /// `\\?\C:\x`, `\\.\C:\x` и `C:\x` — одно место, как и у настоящей
        /// системы.
        fn key(path: &str) -> String {
            let path = path.to_lowercase();
            [r"\\?\", r"\\.\"].iter().find_map(|prefix| path.strip_prefix(prefix)).map(str::to_owned).unwrap_or(path)
        }

        /// Точка соединения или символическая ссылка с полной целью.
        fn link(mut self, at: &str, to: Option<&str>) -> Fake {
            self.links.insert(Fake::key(at), to.map(|to| Lead::Absolute(PathBuf::from(to))));
            self
        }

        /// Относительная символическая ссылка.
        fn relative_link(mut self, at: &str, to: &str) -> Fake {
            self.links.insert(Fake::key(at), Some(Lead::Relative(PathBuf::from(to))));
            self
        }

        fn walk(&self, path: &str) -> Walk {
            let look = |path: &Path| {
                let key = Fake::key(&path.to_string_lossy());
                if self.missing.contains(&key) {
                    return Look::Missing;
                }
                if self.unknown.contains(&key) {
                    return Look::Unknown;
                }
                if self.failed.contains(&key) {
                    return Look::Failed("том не готов".to_owned());
                }
                match self.links.get(&key) {
                    Some(target) => Look::Link(target.clone()),
                    None => Look::Plain,
                }
            };
            let drive = |letter: char| self.drives.get(&letter).cloned();
            walk(Path::new(path), 0, &look, &drive)
        }

        fn check(&self, path: &str) -> bool {
            self.walk(path) == Walk::Network
        }
    }

    #[test]
    fn a_local_path_stays_local() {
        let fs = Fake::new();
        assert!(!fs.check(r"C:\Program Files\app\app.exe"));
        assert!(!fs.check(r"\\?\C:\Program Files\app\app.exe"));
        assert!(!fs.check(r"\\.\C:\Program Files\app\app.exe"));
        assert!(!fs.check(r"\??\C:\Program Files\app\app.exe"));
        // Неполный путь — не сетевой; о нём скажет другая проверка.
        assert!(!fs.check("app.exe"));
        assert_eq!(fs.walk("app.exe"), Walk::Partial);
    }

    #[test]
    fn a_link_to_a_server_is_caught_without_following_it() {
        // Символическая ссылка в своём профиле на общую папку чужого сервера.
        let fs = Fake::new().link(r"C:\Users\me\j", Some(r"\\?\UNC\evil\share"));
        assert!(fs.check(r"C:\Users\me\j\app.exe"));
        // Тот же каталог без ссылки по дороге — свой.
        assert!(!fs.check(r"C:\Users\me\k\app.exe"));
        // Ссылка на сам файл.
        let fs = Fake::new().link(r"C:\Users\me\app.exe", Some(r"\\evil\share\app.exe"));
        assert!(fs.check(r"C:\Users\me\app.exe"));
    }

    #[test]
    fn links_are_followed_in_chains_and_relative_ones_from_their_folder() {
        // Точка соединения на локальный каталог, в котором лежит ссылка на сервер.
        let fs = Fake::new()
            .link(r"C:\Users\me\j", Some(r"\\?\C:\Data"))
            .link(r"C:\Data\deep", Some(r"\??\UNC\evil\share"));
        assert!(fs.check(r"C:\Users\me\j\deep\app.exe"));
        assert!(!fs.check(r"C:\Users\me\j\other\app.exe"));
        // Относительная ссылка: `C:\Users\me\r` → `..\shared` = `C:\Users\shared`.
        let fs = Fake::new()
            .relative_link(r"C:\Users\me\r", r"..\shared")
            .link(r"C:\Users\shared", Some(r"\\evil\share"));
        assert!(fs.check(r"C:\Users\me\r\app.exe"));
        // Та же относительная ссылка в пути `\\?\…`: её `..` Windows сводит
        // сама, и это не повод считать путь сомнительным.
        let fs = Fake::new().relative_link(r"C:\Users\me\r", r"..\shared");
        assert_eq!(fs.walk(r"\\?\C:\Users\me\r\app.exe"), Walk::Local(PathBuf::from(r"\\?\C:\Users\shared\app.exe")));
        // Точка соединения с целью без `\` в начале — не путь, а имя,
        // которое Windows не разберёт: сомнительно.
        let fs = Fake::new().link(r"C:\Users\me\r", Some(r"..\shared"));
        assert!(fs.check(r"C:\Users\me\r\app.exe"));
    }

    #[test]
    fn a_relative_link_from_the_root_stays_on_its_volume() {
        // `mklink /D C:\Users\me\games \Games`: Windows пишет цель
        // относительной, и ведёт она в корень того же тома.
        let fs = Fake::new().relative_link(r"C:\Users\me\games", r"\Games");
        assert_eq!(fs.walk(r"C:\Users\me\games\app.exe"), Walk::Local(PathBuf::from(r"C:\Games\app.exe")));
        assert_eq!(fs.walk(r"\\?\C:\Users\me\games\app.exe"), Walk::Local(PathBuf::from(r"\\?\C:\Games\app.exe")));
        // `..` выше корня не поднимается, `.` пропускается.
        let fs = Fake::new().relative_link(r"C:\Users\me\games", r"\..\.\Games");
        assert_eq!(fs.walk(r"C:\Users\me\games\app.exe"), Walk::Local(PathBuf::from(r"C:\Games\app.exe")));
        // Ссылка на томе, подключённом в папку, — от корня этого тома, а не C:.
        let volume = r"\\?\Volume{0b1c2d3e-0000-0000-0000-100000000000}\";
        let fs = Fake::new()
            .link(r"C:\Mount\Data", Some(volume))
            .relative_link(&format!("{volume}games"), r"\Store\Games");
        assert_eq!(
            fs.walk(r"C:\Mount\Data\games\app.exe"),
            Walk::Local(PathBuf::from(format!("{volume}Store\\Games\\app.exe")))
        );
        // А дальше — как обычно: ссылка на сервер в корне тома видна.
        let fs = Fake::new()
            .relative_link(r"C:\Users\me\games", r"\Games")
            .link(r"C:\Games", Some(r"\\evil\share"));
        assert!(fs.check(r"C:\Users\me\games\app.exe"));
        // Та же цель у точки соединения — имя диспетчера объектов.
        let fs = Fake::new().link(r"C:\Users\me\games", Some(r"\Games"));
        assert!(fs.check(r"C:\Users\me\games\app.exe"));
        // Относительная ссылка, записанная как сетевой путь или с буквой
        // диска, — не то, что пишет Windows: сетевая и сомнительная.
        for target in [r"\\evil\share", r"D:\Games", r"D:Games"] {
            let fs = Fake::new().relative_link(r"C:\Users\me\games", target);
            assert!(fs.check(r"C:\Users\me\games\app.exe"), "{target}");
        }
    }

    #[test]
    fn a_folder_that_cannot_be_opened_for_local_reasons_is_not_network() {
        // Нет носителя, том заперт BitLocker, каталог удаляется: путь не
        // открыть, но сетевым он от этого не стал.
        let mut fs = Fake::new().link(r"C:\Users\me\j\deep", Some(r"\\evil\share"));
        fs.failed.push(r"c:\users\me\j".to_owned());
        assert_eq!(fs.walk(r"C:\Users\me\j\deep\app.exe"), Walk::Failed("том не готов".to_owned()));
        assert!(!fs.check(r"C:\Users\me\j\deep\app.exe"));
    }

    #[test]
    fn doubtful_links_are_not_touched() {
        // Куда ведёт — не прочесть.
        let fs = Fake::new().link(r"C:\Users\me\j", None);
        assert!(fs.check(r"C:\Users\me\j\app.exe"));
        // Ссылка на саму себя: цепочка не кончается.
        let fs = Fake::new().link(r"C:\loop", Some(r"C:\loop"));
        assert!(fs.check(r"C:\loop\app.exe"));
    }

    #[test]
    fn links_to_object_manager_names_are_doubtful() {
        // Точку соединения на `\RPC Control` любой ставит на свою папку, а
        // там — символическая ссылка диспетчера объектов на что угодно.
        // Приклеенная к `C:\` такая цель выглядела бы пропавшей папкой.
        for target in [r"\RPC Control", r"\GLOBAL??\UNC\evil\share", r"\Device\Mup\x", "/RPC Control"] {
            let fs = Fake::new().link(r"C:\Users\me\j", Some(target));
            assert!(fs.check(r"C:\Users\me\j\app.exe"), "{target}");
        }
        // Относительно текущего каталога диска — у службы он свой.
        let fs = Fake::new().link(r"C:\Users\me\j", Some("D:app"));
        assert!(fs.check(r"C:\Users\me\j\app.exe"));
    }

    #[test]
    fn a_folder_that_cannot_be_looked_at_is_doubtful() {
        // Хозяин каталога запретил SYSTEM смотреть на ссылку, а пройти
        // через неё Windows от имени SYSTEM всё равно может.
        let mut fs = Fake::new().link(r"C:\Users\me\j", Some(r"\\evil\share"));
        fs.unknown.push(r"c:\users\me\j".to_owned());
        assert!(fs.check(r"C:\Users\me\j\app.exe"));
        let mut fs = Fake::new();
        fs.unknown.push(r"c:\users\me\app.exe".to_owned());
        assert!(fs.check(r"C:\Users\me\app.exe"));
    }

    #[test]
    fn a_volume_mounted_into_a_folder_is_local() {
        // Том, подключённый в папку, — та же точка соединения, но на номер
        // тома, а не на сервер.
        let volume = r"\\?\Volume{0b1c2d3e-0000-0000-0000-100000000000}\";
        let fs = Fake::new().link(r"C:\Mount\Data", Some(volume));
        assert!(!fs.check(r"C:\Mount\Data\app\app.exe"));
        assert_eq!(fs.walk(r"C:\Mount\Data\app\app.exe"), Walk::Local(PathBuf::from(format!("{volume}app\\app.exe"))));
        // Тот же том по номеру, написанный напрямую, — и через `\\?\`, и
        // через `\\.\`.
        let direct = r"\\.\Volume{0b1c2d3e-0000-0000-0000-100000000000}\app\app.exe";
        assert_eq!(fs.walk(direct), Walk::Local(PathBuf::from(direct)));
        assert!(!fs.check(&format!("{volume}app\\app.exe")));
        // А ссылка на сервер внутри такого тома — по-прежнему сетевая.
        let fs = fs.link(&format!("{volume}app"), Some(r"\\evil\share"));
        assert!(fs.check(r"C:\Mount\Data\app\app.exe"));
        assert!(fs.check(direct));
        // Прочие устройства `\\.\…` — не тома.
        assert!(fs.check(r"\\.\pipe\x\app.exe"));
    }

    #[test]
    fn parent_steps_are_taken_like_windows_takes_them() {
        // `j` — ссылка на сервер, но `j\..` её не проходит: Windows сводит
        // `..` по строке, прежде чем открыть.
        let fs = Fake::new().link(r"C:\Users\me\j", Some(r"\\evil\share"));
        assert!(!fs.check(r"C:\Users\me\j\..\app.exe"));
        assert_eq!(fs.walk(r"C:\Users\me\j\..\app.exe"), Walk::Local(PathBuf::from(r"C:\Users\me\app.exe")));
        // А `\\?\…` Windows не сводит: путь проходит через `j` до `..`.
        assert!(fs.check(r"\\?\C:\Users\me\j\..\app.exe"));
        assert!(fs.check(r"\??\C:\Users\me\j\..\app.exe"));
        assert!(fs.check(r"\\?\C:\Users\me\.\app.exe"));
        // Точку в конце части Windows срезает: `j.` — это `j`.
        assert!(fs.check(r"C:\Users\me\j.\app.exe"));
    }

    #[test]
    fn a_missing_folder_ends_the_walk() {
        let mut fs = Fake::new().link(r"C:\gone\j", Some(r"\\evil\share"));
        fs.missing.push(r"c:\gone".to_owned());
        assert!(!fs.check(r"C:\gone\j\app.exe"));
        assert_eq!(fs.walk(r"C:\gone\j\app.exe"), Walk::Missing);
    }

    #[test]
    fn network_and_substituted_drives_are_seen_by_their_letter() {
        let mut fs = Fake::new();
        fs.drives.insert('Z', r"\Device\LanmanRedirector\;Z:000000000001a2b3\evil\share".to_owned());
        fs.drives.insert('S', r"\??\C:\Games".to_owned());
        fs.drives.insert('U', r"\??\UNC\evil\share".to_owned());
        assert!(fs.check(r"Z:\app.exe"));
        assert!(fs.check(r"U:\app.exe"));
        assert!(!fs.check(r"S:\app.exe"));
        assert_eq!(fs.walk(r"S:\app.exe"), Walk::Local(PathBuf::from(r"C:\Games\app.exe")));
        // Подстановка на каталог, по дороге к которому — ссылка на сервер.
        let mut fs = fs.link(r"C:\Games", Some(r"\\evil\share"));
        fs.drives.insert('S', r"\??\C:\Games".to_owned());
        assert!(fs.check(r"S:\app.exe"));
        // Буквы нет вовсе — открыть такой путь не выйдет, обращения не будет.
        assert!(!fs.check(r"Q:\app.exe"));
    }

    #[test]
    fn the_walked_path_becomes_a_kernel_name() {
        let drive = |letter: char| match letter {
            'C' => Some(r"\Device\HarddiskVolume3".to_owned()),
            'S' => Some(r"\??\C:\Games".to_owned()),
            'Z' => Some(r"\Device\LanmanRedirector\;Z:000000000001a2b3\evil\share".to_owned()),
            _ => None,
        };
        let volume = |name: &str| {
            name.eq_ignore_ascii_case("Volume{0b1c2d3e-0000-0000-0000-100000000000}")
                .then(|| r"\Device\HarddiskVolume7".to_owned())
        };
        let name = |path: &str| kernel_name(Path::new(path), &drive, &volume);
        assert_eq!(
            name(r"C:\Program Files\app.exe").as_deref(),
            Some(r"\Device\HarddiskVolume3\Program Files\app.exe")
        );
        assert_eq!(name(r"\\?\c:\app.exe").as_deref(), Some(r"\Device\HarddiskVolume3\app.exe"));
        assert_eq!(name(r"\\.\C:\app.exe").as_deref(), Some(r"\Device\HarddiskVolume3\app.exe"));
        assert_eq!(
            name(r"\\?\Volume{0b1c2d3e-0000-0000-0000-100000000000}\app\app.exe").as_deref(),
            Some(r"\Device\HarddiskVolume7\app\app.exe")
        );
        assert_eq!(
            name(r"\\.\Volume{0b1c2d3e-0000-0000-0000-100000000000}\app\app.exe").as_deref(),
            Some(r"\Device\HarddiskVolume7\app\app.exe")
        );
        assert_eq!(name(r"C:\").as_deref(), Some(r"\Device\HarddiskVolume3\"));
        // Буква стала подстановкой или сетевым диском уже после прохода, буквы
        // нет, путь неполный — имени нет.
        assert_eq!(name(r"S:\app.exe"), None);
        assert_eq!(name(r"Z:\app.exe"), None);
        assert_eq!(name(r"Q:\app.exe"), None);
        assert_eq!(name(r"C:app.exe"), None);
        assert_eq!(name(r"\\?\Volume{ffffffff-0000-0000-0000-100000000000}\app.exe"), None);
    }

    #[test]
    fn unc_spellings_become_mup_names_without_access() {
        let name = |path: &str| unc_kernel_name(Path::new(path));
        let expected = Some(r"\device\mup\server\share\dir\app.exe".to_owned());
        for path in [
            r"\\server\share\dir\app.exe",
            r"//server/share/dir/app.exe",
            r"\\?\UNC\server\share\dir\app.exe",
            r"\??\UNC\server\share\dir\app.exe",
            r"\\.\UNC\server\share\dir\app.exe",
        ] {
            assert_eq!(name(path).map(|n| n.to_ascii_lowercase()), expected, "{path}");
        }
        for path in [
            // WebDAV, устройства, сетевая буква — не написанный UNC.
            r"\\server@SSL@443\DavWWWRoot\app.exe",
            r"\\server\DavWWWRoot\app.exe",
            r"\\?\GLOBALROOT\Device\Mup\server\share\app.exe",
            r"\\.\pipe\x\y",
            r"Z:\app.exe",
            // Это Windows сначала переписала бы.
            r"\\server\share\dir\..\app.exe",
            r"\\server\share\.\app.exe",
            r"\\server\share\dir.\app.exe",
            r"\\server\share\\app.exe",
            r"\\?\UNC\server\share\dir/app.exe",
            // Нет файла.
            r"\\server\share",
        ] {
            assert_eq!(name(path), None, "{path}");
        }
    }

    /// На живой системе: свой исполняемый файл — не сетевой (если сборка не
    /// лежит на сетевом диске), открывается и называется так же, как его
    /// назвала бы Windows.
    #[test]
    fn the_running_test_is_local() {
        let me = std::env::current_exe().unwrap();
        if is_network(&me) {
            println!("ПРОВЕРКИ НЕ БЫЛО: тест запущен с сетевого пути {}", me.display());
            return;
        }
        assert!(!reaches_network(&me), "{}", me.display());
        let file = open_local(&me).unwrap();
        assert_eq!(file.dos_name(), Some(std::fs::canonicalize(&me).unwrap()));
        assert!(file.kernel_name().unwrap().starts_with(r"\Device\"));
        assert!(!gone(&me));
        assert!(gone(&me.with_file_name("vpnsplit-нет-такого.exe")));
    }

    /// На живой системе: открытие не проходит точку соединения. Точка
    /// соединения создаётся без прав; подменить ею каталог между проходом и
    /// открытием — это и есть гонка, которую закрывает `OBJ_DONT_REPARSE`.
    #[test]
    fn a_junction_is_not_passed_when_opening() {
        let dir = std::env::temp_dir().join(format!("vpnsplit-junction-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let real = dir.join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("Мой app.exe"), b"").unwrap();
        let junction = dir.join("j");
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&real)
            .output()
            .map(|out| out.status.success())
            .unwrap_or(false);
        if !made {
            println!("ПРОВЕРКИ НЕ БЫЛО: точку соединения не создать");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        // Как если бы проход видел `j` обычным каталогом, а к открытию его
        // подменили: имя ядра строится по пути через `j`.
        let raced = kernel_name(&junction.join("Мой app.exe"), &drive_target, &dos_device).unwrap();
        assert_eq!(open_kernel(&raced).err(), Some(Refusal::Network), "{raced}");
        // Без подмены — тот же файл открывается.
        let direct = kernel_name(&real.join("Мой app.exe"), &drive_target, &dos_device).unwrap();
        assert!(open_kernel(&direct).is_ok(), "{direct}");
        // Обычный путь через ту же точку соединения: проход её разбирает и
        // открывает настоящий файл, не проходя её.
        let file = open_local(&junction.join("Мой app.exe")).unwrap();
        assert_eq!(file.dos_name(), Some(std::fs::canonicalize(real.join("Мой app.exe")).unwrap()));
        drop(file);
        let _ = std::fs::remove_dir(&junction);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Создаёт точку соединения `junction` → `target` (`mklink /J`, прав не
    /// нужно). `false` — не вышло.
    fn mklink_junction(junction: &Path, target: &Path) -> bool {
        std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(junction)
            .arg(target)
            .output()
            .map(|out| out.status.success())
            .unwrap_or(false)
    }

    /// На живой системе: каталог, который проход уже видел обычным, к
    /// следующему шагу подменён точкой соединения. Следующий шаг через неё
    /// не проходит, а отказывает — и проход считает путь сомнительным. На
    /// месте точки соединения на локальный каталог могла быть
    /// символическая ссылка на `\\сервер\…`: прошёл бы шаг через неё — это
    /// было бы обращение к серверу от имени SYSTEM.
    #[test]
    fn a_folder_swapped_for_a_junction_mid_walk_is_not_passed() {
        let dir = std::env::temp_dir().join(format!("vpnsplit-swap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let real = dir.join("real");
        let plain = dir.join("j");
        std::fs::create_dir_all(real.join("a")).unwrap();
        std::fs::create_dir_all(plain.join("a")).unwrap();
        std::fs::write(real.join("a").join("app.exe"), b"").unwrap();
        std::fs::write(plain.join("a").join("app.exe"), b"").unwrap();
        let app = plain.join("a").join("app.exe");
        // Без подмены — обычный локальный путь.
        assert_eq!(walk(&app, 0, &look, &drive_target), Walk::Local(app.clone()));
        let swapped = std::cell::Cell::new(false);
        let made = std::cell::Cell::new(true);
        let racing = |path: &Path| {
            let seen = look(path);
            if path == plain && !swapped.replace(true) {
                assert_eq!(seen, Look::Plain);
                std::fs::rename(&plain, dir.join("old")).unwrap();
                made.set(mklink_junction(&plain, &real));
            }
            seen
        };
        let outcome = walk(&app, 0, &racing, &drive_target);
        if made.get() {
            assert_eq!(outcome, Walk::Network);
            // Сам по себе шаг через подменённый каталог — отказ, а не
            // сведения о файле за точкой соединения.
            assert_eq!(look(&plain.join("a")), Look::Unknown);
            assert_eq!(look(&app), Look::Unknown);
            // Сама точка соединения видна и читается.
            let target = look(&plain);
            assert!(
                matches!(&target, Look::Link(Some(Lead::Absolute(to))) if to.to_string_lossy().ends_with("real")),
                "{target:?}"
            );
            let _ = std::fs::remove_dir(&plain);
        } else {
            println!("ПРОВЕРКИ НЕ БЫЛО: точку соединения не создать");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// На живой системе: что видит шаг прохода у обычных мест.
    #[test]
    fn plain_places_are_seen_as_they_are() {
        let me = std::env::current_exe().unwrap();
        if is_network(&me) {
            println!("ПРОВЕРКИ НЕ БЫЛО: тест запущен с сетевого пути {}", me.display());
            return;
        }
        assert_eq!(look(&me), Look::Plain);
        assert_eq!(look(me.parent().unwrap()), Look::Plain);
        assert_eq!(look(&me.with_file_name("vpnsplit-нет-такого.exe")), Look::Missing);
        assert_eq!(look(&me.with_file_name("vpnsplit-нет-такого").join("x.exe")), Look::Missing);
        // Часть пути — файл, а не каталог: такого пути нет.
        assert_eq!(look(&me.join("x.exe")), Look::Missing);
        assert!(gone(&me.join("x.exe")));
    }

    /// На живой системе: локальный том по номеру открывается и через
    /// `\\?\Volume{…}\`, и через `\\.\Volume{…}\`.
    #[test]
    fn a_volume_by_its_number_is_local() {
        use windows_sys::Win32::Storage::FileSystem::GetVolumeNameForVolumeMountPointW;
        let me = std::env::current_exe().unwrap();
        let Some(Component::Prefix(prefix)) = me.components().next() else { return };
        let Prefix::Disk(letter) = prefix.kind() else {
            println!("ПРОВЕРКИ НЕ БЫЛО: тест запущен не с диска с буквой: {}", me.display());
            return;
        };
        let root: Vec<u16> = format!("{}:\\", letter as char).encode_utf16().chain(std::iter::once(0)).collect();
        let mut volume = [0u16; 64];
        let done = unsafe { GetVolumeNameForVolumeMountPointW(root.as_ptr(), volume.as_mut_ptr(), 64) };
        assert_ne!(done, 0);
        let end = volume.iter().position(|&c| c == 0).unwrap();
        let volume = String::from_utf16(&volume[..end]).unwrap();
        let rest: PathBuf = me.components().skip(2).collect();
        let expected = open_local(&me).unwrap().kernel_name();
        for spelling in [volume.clone(), volume.replacen(r"\\?\", r"\\.\", 1)] {
            let path = PathBuf::from(&spelling).join(&rest);
            assert!(!is_network(&path), "{}", path.display());
            assert!(!reaches_network(&path), "{}", path.display());
            assert_eq!(open_local(&path).ok().and_then(|file| file.kernel_name()), expected, "{}", path.display());
        }
    }

    /// На живой системе: символическая ссылка на сервер видна без обращения
    /// к нему. Создать ссылку без прав можно только в режиме разработчика.
    #[test]
    fn a_real_link_to_a_server_is_seen() {
        let dir = std::env::temp_dir().join(format!("vpnsplit-netpath-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let link = dir.join("share");
        // `.invalid` не разрешается ни в одной сети: даже пройди проверка по
        // ссылке, ходить было бы некуда.
        match std::os::windows::fs::symlink_dir(r"\\vpnsplit-test.invalid\share", &link) {
            Ok(()) => {
                assert!(reaches_network(&link.join("app.exe")));
                assert_eq!(open_local(&link.join("app.exe")).err(), Some(Refusal::Network));
            }
            Err(e) => println!("ПРОВЕРКИ НЕ БЫЛО: символическую ссылку не создать ({e})"),
        }
        let _ = std::fs::remove_dir(&link);
        let _ = std::fs::remove_dir_all(&dir);
    }

    const MOUNT_POINT: u32 = 0xA000_0003;
    const SYMLINK: u32 = 0xA000_000C;

    /// REPARSE_DATA_BUFFER: имя подстановки с нулём, затем пустое печатное
    /// имя с нулём; у символической ссылки перед именами — признаки.
    fn reparse_buffer(tag: u32, flags: Option<u32>, target: &str) -> Vec<u8> {
        let name: Vec<u16> = target.encode_utf16().collect();
        let name_bytes = (name.len() * 2) as u16;
        let mut data: Vec<u8> = Vec::new();
        for field in [0u16, name_bytes, name_bytes + 2, 0] {
            data.extend_from_slice(&field.to_le_bytes());
        }
        if let Some(flags) = flags {
            data.extend_from_slice(&flags.to_le_bytes());
        }
        for unit in name.iter().chain([0u16, 0u16].iter()) {
            data.extend_from_slice(&unit.to_le_bytes());
        }
        let mut buffer: Vec<u8> = Vec::new();
        buffer.extend_from_slice(&tag.to_le_bytes());
        buffer.extend_from_slice(&(data.len() as u16).to_le_bytes());
        buffer.extend_from_slice(&0u16.to_le_bytes());
        buffer.extend_from_slice(&data);
        buffer
    }

    #[test]
    fn link_targets_are_read_with_their_kind() {
        let absolute = |text: &str| Some(Lead::Absolute(PathBuf::from(text)));
        assert_eq!(lead_of(&reparse_buffer(MOUNT_POINT, None, r"\??\C:\Data")), absolute(r"\??\C:\Data"));
        assert_eq!(lead_of(&reparse_buffer(MOUNT_POINT, None, r"\RPC Control")), absolute(r"\RPC Control"));
        assert_eq!(lead_of(&reparse_buffer(SYMLINK, Some(0), r"\??\UNC\evil\share")), absolute(r"\??\UNC\evil\share"));
        assert_eq!(
            lead_of(&reparse_buffer(SYMLINK, Some(1), r"\Games")),
            Some(Lead::Relative(PathBuf::from(r"\Games")))
        );
        assert_eq!(
            lead_of(&reparse_buffer(SYMLINK, Some(1), r"..\Игры")),
            Some(Lead::Relative(PathBuf::from(r"..\Игры")))
        );
        // Чужая метка, пустое имя, обрезанный буфер — не разобрать.
        assert_eq!(lead_of(&reparse_buffer(0xA000_001D, None, r"\??\C:\x")), None);
        assert_eq!(lead_of(&reparse_buffer(MOUNT_POINT, None, "")), None);
        let whole = reparse_buffer(SYMLINK, Some(0), r"\??\C:\Data");
        assert_eq!(lead_of(&whole[..whole.len() - 8]), None);
        assert_eq!(lead_of(&whole[..10]), None);
    }

    /// Ставит на пустой каталог точку соединения с целью как есть — так
    /// же, как это сделал бы любой пользователь без прав.
    fn set_junction(dir: &Path, target: &str) -> std::io::Result<()> {
        use windows_sys::Win32::Foundation::{GENERIC_WRITE, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, OPEN_EXISTING,
        };
        const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
        let buffer = reparse_buffer(MOUNT_POINT, None, target);
        let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        unsafe {
            let handle = CreateFileW(
                wide.as_ptr(),
                GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            );
            if handle == INVALID_HANDLE_VALUE {
                return Err(std::io::Error::last_os_error());
            }
            let mut returned = 0u32;
            let done = DeviceIoControl(
                handle,
                FSCTL_SET_REPARSE_POINT,
                buffer.as_ptr().cast(),
                buffer.len() as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            );
            let error = std::io::Error::last_os_error();
            CloseHandle(handle);
            if done == 0 {
                return Err(error);
            }
        }
        Ok(())
    }

    /// На живой системе: точка соединения на имя диспетчера объектов
    /// (`\RPC Control`) ставится без прав на свою папку, `read_link` отдаёт
    /// её цель как есть, и путь через неё считается сомнительным, а не
    /// пропавшим.
    #[test]
    fn a_real_junction_to_an_object_manager_name_is_doubtful() {
        let dir = std::env::temp_dir().join(format!("vpnsplit-rpc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let junction = dir.join("j");
        std::fs::create_dir_all(&junction).unwrap();
        for target in [r"\RPC Control", r"\GLOBAL??\UNC\vpnsplit-test.invalid\share", r"\Device\Mup\x"] {
            if let Err(e) = set_junction(&junction, target) {
                println!("ПРОВЕРКИ НЕ БЫЛО: точку соединения на {target} не поставить ({e})");
                continue;
            }
            assert_eq!(look(&junction), Look::Link(Some(Lead::Absolute(PathBuf::from(target)))), "{target}");
            let path = junction.join("app.exe");
            assert!(reaches_network(&path), "{target}");
            assert_eq!(open_local(&path).err(), Some(Refusal::Network), "{target}");
            assert!(!gone(&path), "{target}");
        }
        let _ = std::fs::remove_dir(&junction);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

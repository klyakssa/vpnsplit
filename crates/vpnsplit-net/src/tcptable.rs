//! Чьё это соединение: таблица TCP с номерами процессов.
//!
//! На слое пакетов WinDivert номера процесса нет вовсе — там только адреса
//! и порты. А решение «в туннель или нет» принимается по приложению.
//! Мостик между тем и другим — таблица соединений ядра: по местному порту
//! она отдаёт номер процесса-владельца.
//!
//! Слой FLOW отдаёт то же самое и сразу, но только для потоков, открытых
//! при живом наблюдении. Для первого пакета соединения, которое началось
//! раньше нашей ручки, остаётся только эта таблица.
//!
//! Прав администратора не требует: обычный пользователь видит владельцев
//! всех соединений. Оборвать соединение (`kill`) — требует: это делает
//! служба под SYSTEM.

use std::ffi::c_void;
use std::net::Ipv4Addr;
use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, SetTcpEntry, MIB_TCPROW_LH, MIB_TCPROW_LH_0, MIB_TCP_STATE_DELETE_TCB,
    MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_SYN_SENT, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;

/// Соединение установлено (`MIB_TCP_STATE_ESTAB`).
pub const ESTABLISHED: u32 = MIB_TCP_STATE_ESTAB as u32;
/// Начало соединения отправлено, ответа ещё нет (`MIB_TCP_STATE_SYN_SENT`).
pub const SYN_SENT: u32 = MIB_TCP_STATE_SYN_SENT as u32;

/// Строка таблицы: соединение и его хозяин.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Connection {
    pub local: Ipv4Addr,
    pub local_port: u16,
    pub remote: Ipv4Addr,
    pub remote_port: u16,
    pub pid: u32,
    /// Состояние, `MIB_TCP_STATE`: слушает, установлено, закрывается.
    pub state: u32,
}

/// `MIB_TCPROW_OWNER_PID`. Порты лежат в младших двух байтах двойного
/// слова и **в сетевом порядке** — отсюда разбор через `to_ne_bytes`.
#[repr(C)]
#[derive(Clone, Copy)]
struct Row {
    state: u32,
    local_addr: u32,
    local_port: u32,
    remote_addr: u32,
    remote_port: u32,
    pid: u32,
}

/// Сколько раз переспрашивать таблицу, если она выросла между вопросом о
/// размере и чтением. Обычно хватает второй попытки; больше — значит
/// таблица растёт быстрее, чем мы читаем, и это уже сбой.
const ATTEMPTS: usize = 8;

/// Больше этого буфер не растёт: таблица в миллионы строк — не таблица, а
/// ошибка в ответе, и выделять под неё память незачем.
const LARGEST: u32 = 64 << 20;

/// Читает таблицу ядра вызовом вида `GetExtended*Table`: `call` получает
/// буфер (или пустой указатель) и его размер, возвращает код и кладёт в
/// размер, сколько нужно.
///
/// Между вопросом о размере и чтением таблица может вырасти — тогда вызов
/// вернёт «мало места», и это не ошибка, а повод спросить снова, с запасом.
/// Раньше на этом месте возвращалась пустая таблица, и путь B решал, что у
/// соединения хозяина нет: при параллельных соединениях браузера это
/// случалось регулярно.
///
/// `Err` — таблицу прочитать не удалось. Это не то же самое, что «хозяина
/// нет», и вызывающий обязан их различать.
pub(crate) fn read_table(
    mut call: impl FnMut(*mut c_void, &mut u32) -> u32,
) -> std::io::Result<Vec<u8>> {
    let mut buffer: Vec<u8> = Vec::new();
    for _ in 0..ATTEMPTS {
        let pointer =
            if buffer.is_empty() { std::ptr::null_mut() } else { buffer.as_mut_ptr() as *mut c_void };
        let mut size = buffer.len() as u32;
        match call(pointer, &mut size) {
            0 => return Ok(buffer),
            ERROR_INSUFFICIENT_BUFFER => {
                // Запас на строки, появившиеся до следующего вызова.
                let grown = size.saturating_add(size / 4).saturating_add(1024);
                if grown > LARGEST {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::OutOfMemory,
                        format!("таблица просит {size} байт — не верю"),
                    ));
                }
                buffer = vec![0u8; grown as usize];
            }
            code => return Err(std::io::Error::from_raw_os_error(code as i32)),
        }
    }
    Err(std::io::Error::other(format!(
        "таблица росла быстрее, чем читалась: {ATTEMPTS} попыток"
    )))
}

/// Все соединения TCP над IPv4 с номерами процессов.
pub fn connections() -> std::io::Result<Vec<Connection>> {
    let buffer = read_table(|buffer, size| unsafe {
        GetExtendedTcpTable(buffer, size, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_ALL, 0)
    })?;
    Ok(parse(&buffer))
}

/// Разбор буфера: число строк, за ним сами строки. Вынесено отдельно,
/// чтобы раскладку можно было проверить, не обращаясь к системе.
fn parse(buffer: &[u8]) -> Vec<Connection> {
    if buffer.len() < 4 {
        return Vec::new();
    }
    let count = u32::from_ne_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]) as usize;
    let rows = buffer.len().saturating_sub(4) / std::mem::size_of::<Row>();
    let count = count.min(rows);
    let mut result = Vec::with_capacity(count);
    for i in 0..count {
        let at = 4 + i * std::mem::size_of::<Row>();
        // Строки идут вплотную и выровнены по 4 байта, как и само число.
        let row: Row = unsafe { std::ptr::read_unaligned(buffer[at..].as_ptr() as *const Row) };
        result.push(Connection {
            local: Ipv4Addr::from(row.local_addr.to_ne_bytes()),
            local_port: port(row.local_port),
            remote: Ipv4Addr::from(row.remote_addr.to_ne_bytes()),
            remote_port: port(row.remote_port),
            pid: row.pid,
            state: row.state,
        });
    }
    result
}

/// Порт из двойного слова: значащие два байта — первые, в сетевом порядке.
fn port(value: u32) -> u16 {
    let bytes = value.to_ne_bytes();
    u16::from_be_bytes([bytes[0], bytes[1]])
}

/// Обратное к `port`: порт в двойное слово так, как его ждёт система.
fn port_word(port: u16) -> u32 {
    let [high, low] = port.to_be_bytes();
    u32::from_ne_bytes([high, low, 0, 0])
}

/// Адрес в двойное слово: байты адреса по порядку, как в таблице.
fn address_word(address: Ipv4Addr) -> u32 {
    u32::from_ne_bytes(address.octets())
}

/// Строка для `SetTcpEntry`, которая велит оборвать это соединение.
fn delete_row(connection: &Connection) -> MIB_TCPROW_LH {
    MIB_TCPROW_LH {
        Anonymous: MIB_TCPROW_LH_0 { State: MIB_TCP_STATE_DELETE_TCB },
        dwLocalAddr: address_word(connection.local),
        dwLocalPort: port_word(connection.local_port),
        dwRemoteAddr: address_word(connection.remote),
        dwRemotePort: port_word(connection.remote_port),
    }
}

/// Оборвать соединение: `SetTcpEntry` с состоянием `DELETE_TCB`. Обе
/// стороны узнают об этом как о сбросе — приложение получает ошибку на
/// сокете и, если умеет, соединяется заново.
///
/// Нужны права администратора (служба работает под SYSTEM). Соединение
/// называется всей четвёркой — местным и удалённым адресом и портом, — и
/// только такое, какое есть в таблице прямо сейчас: номер процесса здесь не
/// участвует вовсе, поэтому проверять хозяина — дело вызывающего, и делать
/// это надо прямо перед вызовом.
pub fn kill(connection: &Connection) -> std::io::Result<()> {
    let row = delete_row(connection);
    match unsafe { SetTcpEntry(&row) } {
        0 => Ok(()),
        code => Err(std::io::Error::from_raw_os_error(code as i32)),
    }
}

/// Кому принадлежит соединение с этим местным портом и этим собеседником.
/// Порт без собеседника неоднозначен: один и тот же номер может быть занят
/// слушающим сокетом и исходящим соединением другого процесса.
///
/// `Ok(None)` — таблица прочитана, и такого соединения в ней нет; `Err` —
/// таблицу прочитать не удалось, и хозяин неизвестен.
pub fn owner(local_port: u16, remote: Ipv4Addr, remote_port: u16) -> std::io::Result<Option<u32>> {
    Ok(connections()?
        .into_iter()
        .find(|c| c.local_port == local_port && c.remote == remote && c.remote_port == remote_port)
        .map(|c| c.pid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_is_not_empty_and_has_sane_rows() {
        let all = connections().expect("таблица TCP");
        assert!(!all.is_empty(), "в системе всегда есть соединения TCP");
        // Хотя бы одна строка должна быть осмысленной: порт не нулевой,
        // номер процесса не нулевой.
        assert!(all.iter().any(|c| c.local_port != 0 && c.pid != 0));
    }

    /// Главная проверка: открываем настоящее соединение и ищем себя.
    /// Если разбор раскладки или порядок байт в порту неверны, найти себя
    /// не удастся — а это ровно та ошибка, которая на пути B выглядела бы
    /// как «приложение не опознано».
    #[test]
    fn our_own_connection_points_back_at_us() {
        use std::io::Write;
        use std::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").expect("слушатель");
        let address = listener.local_addr().expect("адрес слушателя");
        let mut client = TcpStream::connect(address).expect("соединение");
        let (mut accepted, _) = listener.accept().expect("приём");
        // Данные нужны, чтобы соединение точно оказалось установленным.
        client.write_all(b"x").expect("запись");
        accepted.flush().ok();

        let local = client.local_addr().expect("местный адрес");
        let me = std::process::id();
        let found = owner(
            local.port(),
            Ipv4Addr::LOCALHOST,
            address.port(),
        )
        .expect("таблица TCP");
        assert_eq!(found, Some(me), "своё же соединение должно указывать на нас");
    }

    #[test]
    fn ports_are_read_from_the_leading_bytes_in_network_order() {
        // 443 в сетевом порядке — 0x01BB → байты 0x01, 0xBB.
        let value = u32::from_ne_bytes([0x01, 0xBB, 0, 0]);
        assert_eq!(port(value), 443);
        assert_eq!(port(u32::from_ne_bytes([0, 80, 0, 0])), 80);
    }

    /// Строка, которой соединение обрывается, должна называть его ровно
    /// теми же числами, какими его называет таблица: ошибка в порядке байтов
    /// оборвала бы не то соединение или никакое.
    #[test]
    fn the_row_that_kills_a_connection_names_it_as_the_table_does() {
        let connection = Connection {
            local: Ipv4Addr::new(192, 168, 31, 35),
            local_port: 50123,
            remote: Ipv4Addr::new(149, 154, 167, 51),
            remote_port: 443,
            pid: 4242,
            state: ESTABLISHED,
        };
        let row = delete_row(&connection);
        // Та же строка, сложенная в буфер таблицы, читается обратно в то же
        // соединение.
        let table = Row {
            state: unsafe { row.Anonymous.dwState },
            local_addr: row.dwLocalAddr,
            local_port: row.dwLocalPort,
            remote_addr: row.dwRemoteAddr,
            remote_port: row.dwRemotePort,
            pid: 4242,
        };
        let mut buffer = 1u32.to_ne_bytes().to_vec();
        for word in [table.state, table.local_addr, table.local_port, table.remote_addr, table.remote_port, table.pid] {
            buffer.extend_from_slice(&word.to_ne_bytes());
        }
        let back = parse(&buffer);
        assert_eq!(back, vec![Connection { state: MIB_TCP_STATE_DELETE_TCB as u32, ..connection }]);
        // Порт: два старших по смыслу байта — первыми.
        assert_eq!(port_word(443).to_ne_bytes(), [0x01, 0xBB, 0, 0]);
        assert_eq!(port(port_word(50123)), 50123);
    }

    /// Обрыв настоящего соединения. Без прав администратора Windows
    /// отказывает — тогда проверка честно говорит, что её не было.
    #[test]
    fn a_killed_connection_leaves_the_table() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").expect("слушатель");
        let address = listener.local_addr().expect("адрес слушателя");
        let mut client = TcpStream::connect(address).expect("соединение");
        let (_accepted, _) = listener.accept().expect("приём");
        client.write_all(b"x").expect("запись");
        let local = client.local_addr().expect("местный адрес");
        let row = connections()
            .expect("таблица TCP")
            .into_iter()
            .find(|c| c.local_port == local.port() && c.remote_port == address.port())
            .expect("своё соединение в таблице");
        assert_eq!(row.state, ESTABLISHED);
        match kill(&row) {
            Ok(()) => {
                let still = connections()
                    .expect("таблица TCP")
                    .into_iter()
                    .any(|c| c.local_port == local.port() && c.remote_port == address.port() && c.state == ESTABLISHED);
                assert!(!still, "соединение осталось установленным");
                // Сокет узнаёт о сбросе: чтение кончается ошибкой или концом.
                client.set_read_timeout(Some(std::time::Duration::from_secs(2))).ok();
                let mut byte = [0u8; 1];
                assert!(!matches!(client.read(&mut byte), Ok(1)));
            }
            Err(e) => println!("ПРОВЕРКИ НЕ БЫЛО: Windows не дала оборвать соединение ({e}) — нужны права администратора"),
        }
    }

    /// Таблица выросла между вопросом о размере и чтением: надо спросить
    /// снова, а не отдать пустоту.
    #[test]
    fn a_table_that_grew_meanwhile_is_read_again() {
        let mut calls = 0;
        let mut needed = 100u32;
        let buffer = read_table(|pointer, size| {
            calls += 1;
            if pointer.is_null() || *size < needed {
                *size = needed;
                // Дважды таблица успевает вырасти сильнее запаса.
                if calls <= 2 {
                    needed = needed * 2 + 4096;
                }
                return ERROR_INSUFFICIENT_BUFFER;
            }
            0
        })
        .expect("прочитали с третьей-четвёртой попытки");
        assert!(calls >= 3, "попыток {calls}");
        assert!(buffer.len() >= needed as usize);
    }

    #[test]
    fn a_failure_is_an_error_not_an_empty_table() {
        // 87 — ERROR_INVALID_PARAMETER: «не прочитали», а не «никого нет».
        let error = read_table(|_, _| 87).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(87));
        // Таблица растёт бесконечно — тоже ошибка, и попыток конечное число.
        let mut calls = 0;
        assert!(read_table(|_, size| {
            calls += 1;
            *size = size.saturating_add(1 << 20);
            ERROR_INSUFFICIENT_BUFFER
        })
        .is_err());
        assert!(calls <= ATTEMPTS);
        // И запредельный размер не выделяется.
        assert!(read_table(|_, size| {
            *size = u32::MAX;
            ERROR_INSUFFICIENT_BUFFER
        })
        .is_err());
    }

    #[test]
    fn a_truncated_buffer_does_not_panic() {
        assert!(parse(&[]).is_empty());
        assert!(parse(&[1, 0, 0]).is_empty());
        // Заявлено сто строк, а байтов нет: берём столько, сколько влезло.
        let mut buffer = vec![0u8; 4];
        buffer[0] = 100;
        assert!(parse(&buffer).is_empty());
    }
}

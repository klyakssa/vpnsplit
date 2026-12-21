//! Прямые соединения: открытые приложением из списка мимо VPN, пока VPN у
//! него не было или служба не работала.
//!
//! Переписать адрес у установленного TCP нельзя: собеседник знает
//! соединение по адресу, с которого оно открыто, и пакет того же соединения
//! с адреса туннеля для него чужой. Поэтому такое соединение идёт мимо VPN,
//! пока не закроется само. Перевести его в VPN можно одним способом —
//! оборвать: приложение соединится заново, и новое соединение служба уведёт
//! в туннель. Обрыв заметен человеку (переподключение, иногда прерванная
//! загрузка), поэтому служба рвёт только по его согласию, а здесь — две
//! вещи, которые от системы не зависят и проверяются тестами:
//!
//! - **отбор** (`select`): какие строки таблицы TCP — прямые соединения
//!   какого правила;
//! - **учёт находок** (`Ledger`): что найдено у каждого правила и под каким
//!   номером, чтобы окно спрашивало один раз на находку.
//!
//! Отбор делается не на каждый пакет, а в редкие моменты: служба стартовала
//! при работающем приложении, VPN приложения поднялся, человек попросил
//! перевести. Таблица ядра читается тогда же — по пакетам её не читают.

use crate::flows;
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use vpnsplit_net::ipv4;
use vpnsplit_net::tcptable::{self, Connection};

/// Прямое соединение процесса под правилом.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Direct {
    /// Строка таблицы TCP, как она была найдена.
    pub connection: Connection,
    /// Правило, под которым процесс (`AppTarget::key`).
    pub rule: String,
    /// Время создания процесса-хозяина, как его записала родословная.
    /// Номер процесса Windows отдаёт следующему, как только прежний умер;
    /// рвать соединение по одному номеру значило бы, может быть, рвать
    /// чужое. `None` — родословная его не знает, и такое соединение не
    /// рвётся вовсе: спросить время у процесса в миг находки значило бы
    /// поверить номеру, который мог уже смениться.
    pub born: Option<u64>,
}

/// Чем соединение называется однозначно: четвёрка и хозяин.
type Ident = (Ipv4Addr, u16, Ipv4Addr, u16, u32);

impl Direct {
    fn ident(&self) -> Ident {
        ident(&self.connection)
    }

    /// Как этот поток называется в таблице уведённых.
    fn key(&self) -> flows::Key {
        key_of(&self.connection)
    }

    /// То же ли это соединение того же процесса.
    fn same(&self, other: &Direct) -> bool {
        self.ident() == other.ident() && self.born == other.born
    }
}

fn ident(connection: &Connection) -> Ident {
    (
        connection.local,
        connection.local_port,
        connection.remote,
        connection.remote_port,
        connection.pid,
    )
}

fn key_of(connection: &Connection) -> flows::Key {
    flows::Key {
        protocol: ipv4::PROTO_TCP,
        local_port: connection.local_port,
        remote: connection.remote,
        remote_port: connection.remote_port,
    }
}

/// Живое ли это соединение — то, что стоит переводить: **установленное**.
///
/// Только начатые (`SYN_SENT`) не берутся, хотя по таблице они тоже «с
/// домашнего адреса и не уведены». Чаще всего это вовсе не прямые
/// соединения: у приложения, которое без VPN блокируется, начало
/// выбрасывается перехватом и висит в таблице ядра, пока система его
/// повторяет, — наружу не ушло ничего. Когда VPN поднимается, повтор
/// уводится в туннель и с той же четвёркой становится установленным уже
/// там. Возьми мы такие строки — окно спрашивало бы о «соединениях мимо
/// VPN», которых нет, а `move` мог бы оборвать уже уведённое. Настоящее
/// прямое начало (правило без «блокировать», начало выпущено) установится
/// за время одного обмена и будет найдено установленным; пока оно не
/// установлено, по нему ничего не передано, и рвать его не за что.
///
/// Закрывающиеся и слушающие не в счёт тем более: первые уйдут сами, у
/// вторых нет собеседника.
fn live(connection: &Connection) -> bool {
    connection.state == tcptable::ESTABLISHED
}

/// Какие строки таблицы TCP — прямые соединения правил из `wanted`.
///
/// Прямое — это всё сразу:
/// - соединение установлено (см. `live`: только начатые не берутся);
/// - местный адрес — домашний, и это не адрес туннеля. Соединения с адреса
///   туннеля (путь A, приложение само привязалось к VPN) и так в VPN;
/// - собеседник снаружи: не loopback и не своя сеть. Их служба не уводит
///   никогда, рвать их незачем — VPN им ничего не даст;
/// - хозяин — член родословной одного из правил `wanted` (`member` отвечает
///   правилом и временем создания). Процессы не из семьи правила не
///   трогаются ни при каких условиях;
/// - соединения нет в таблице уведённых потоков (`tunneled`). Ядро видит
///   уведённое соединение тоже с домашним адресом — путь B подменяет адрес
///   уже на проводе, — и различить их можно только так.
pub fn select(
    rows: &[Connection],
    home: Ipv4Addr,
    tunnels: &[Ipv4Addr],
    member: impl Fn(u32) -> Option<(String, Option<u64>)>,
    wanted: impl Fn(&str) -> bool,
    tunneled: impl Fn(&flows::Key) -> bool,
) -> Vec<Direct> {
    rows.iter()
        .filter(|row| live(row))
        .filter(|row| row.local == home && !tunnels.contains(&row.local))
        .filter(|row| !ipv4::stays_home(row.remote))
        .filter_map(|row| {
            let (rule, born) = member(row.pid)?;
            if !wanted(&rule) {
                return None;
            }
            if tunneled(&key_of(row)) {
                return None;
            }
            Some(Direct { connection: *row, rule, born })
        })
        .collect()
}

/// Прямое ли это соединение по слову человека: собеседник — в списке
/// «адреса напрямую» правила (`AppRule::keep_home`). Такие не находка:
/// переводить их в VPN не предлагают и сами не рвут.
pub fn kept_home(direct: &Direct, kept: &HashMap<String, Vec<vpnsplit_core::IpNet>>) -> bool {
    kept.get(&direct.rule)
        .is_some_and(|nets| nets.iter().any(|net| net.contains(direct.connection.remote)))
}

/// Какие соединения из таблицы ещё живы — для чистки находок.
pub fn alive(rows: &[Connection]) -> HashSet<Ident> {
    rows.iter().filter(|row| live(row)).map(ident).collect()
}

/// Что рвать по просьбе человека: соединения из находки (`wanted`), которые
/// и сейчас прямые (`fresh` — отбор, сделанный только что) и принадлежат
/// тому же процессу: время создания хозяина сейчас (`created`) то же, что в
/// находке. Остальные пропускаются — второе число.
///
/// Перепроверка нужна потому, что между находкой и согласием проходят
/// минуты: соединение могло закрыться, а его порт — достаться новому
/// соединению другой программы; номер процесса — новому процессу.
pub fn to_kill(
    wanted: &[Direct],
    fresh: &[Direct],
    created: impl Fn(u32) -> Option<u64>,
) -> (Vec<Direct>, u32) {
    let mut doomed = Vec::new();
    let mut skipped = 0;
    for found in wanted {
        let now = fresh.iter().find(|now| now.ident() == found.ident() && now.rule == found.rule);
        let same_process = found.born.is_some()
            && created(found.connection.pid) == found.born
            // Родословная помнит своё время создания — оно тоже должно
            // сойтись: иначе номер уже у другого члена.
            && now.is_some_and(|now| now.born.is_none() || now.born == found.born);
        match now {
            Some(now) if same_process => doomed.push(Direct { born: found.born, ..now.clone() }),
            _ => skipped += 1,
        }
    }
    (doomed, skipped)
}

/// Находка у одного правила.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// Номер находки: окно спрашивает один раз на номер.
    pub epoch: u64,
    pub connections: Vec<Direct>,
    /// Какой по счёту записью легла находка (`Ledger::stamp`).
    stamp: u64,
}

/// Находки по правилам.
#[derive(Default, Debug)]
pub struct Ledger {
    rules: HashMap<String, Found>,
    /// Последний выданный номер. Номера — время в миллисекундах, но не
    /// меньше прошлого плюс один: часы могут отступить назад, а номер — нет.
    last: u64,
    /// Сколько было записей (`record`). Чистка и перевод читают таблицу TCP
    /// без замка находок, а находка может лечь между чтением и чисткой; по
    /// таблице, прочитанной до неё, она выглядела бы закрытой и пропала бы.
    /// Поэтому чистящий запоминает отметку до чтения и не трогает находок
    /// новее неё.
    stamp: u64,
}

impl Ledger {
    /// Записать, что найдено у правил `rules` в миг `now_ms`. Находка
    /// заменяет прежнюю: это свежий взгляд на таблицу. Пустая — убирает.
    ///
    /// Номер меняется, только если найдено что-то, чего прежняя находка не
    /// содержала. VPN, который мигает при плохой связи, иначе каждый раз
    /// заново спрашивал бы человека о тех же соединениях, от перевода которых
    /// он уже отказался.
    ///
    /// Возвращает правила с новым номером и сколько у них соединений.
    pub fn record(&mut self, rules: &[String], found: Vec<Direct>, now_ms: u64) -> Vec<(String, usize)> {
        let epoch = now_ms.max(self.last + 1);
        self.stamp += 1;
        let stamp = self.stamp;
        let mut changed = Vec::new();
        for rule in rules {
            let mine: Vec<Direct> = found.iter().filter(|direct| direct.rule == *rule).cloned().collect();
            if mine.is_empty() {
                self.rules.remove(rule);
                continue;
            }
            let kept = self.rules.get(rule).filter(|old| {
                mine.iter().all(|direct| old.connections.iter().any(|known| known.same(direct)))
            });
            let epoch = match kept {
                Some(old) => old.epoch,
                None => {
                    changed.push((rule.clone(), mine.len()));
                    epoch
                }
            };
            self.rules.insert(rule.clone(), Found { epoch, connections: mine, stamp });
        }
        if !changed.is_empty() {
            self.last = epoch;
        }
        changed
    }

    /// Отметка для `prune` и `retain_of` — брать до чтения таблицы.
    pub fn stamp(&self) -> u64 {
        self.stamp
    }

    /// Выбросить соединения, которых больше нет (`alive` — из таблицы,
    /// прочитанной после отметки `read_at`), и те, что перестали быть
    /// прямыми: их поток теперь в таблице уведённых (`tunneled`). Второе —
    /// не на всякий случай: прямым соединение перестать не может, но
    /// четвёрка может достаться новому, уже уведённому соединению того же
    /// процесса, и «жива ли строка» его не отличит. Номер находки остаётся:
    /// человеку уже могли задать вопрос. Находки новее отметки не трогаются.
    pub fn prune(&mut self, alive: &HashSet<Ident>, tunneled: impl Fn(&flows::Key) -> bool, read_at: u64) {
        for found in self.rules.values_mut().filter(|found| found.stamp <= read_at) {
            found
                .connections
                .retain(|direct| alive.contains(&direct.ident()) && !tunneled(&direct.key()));
        }
        self.rules.retain(|_, found| !found.connections.is_empty());
    }

    /// Оставить у правила только то, на что `keep` скажет да, — если его
    /// находка не новее отметки `read_at`.
    pub fn retain_of(&mut self, rule: &str, keep: impl Fn(&Direct) -> bool, read_at: u64) {
        if let Some(found) = self.rules.get_mut(rule).filter(|found| found.stamp <= read_at) {
            found.connections.retain(keep);
            if found.connections.is_empty() {
                self.rules.remove(rule);
            }
        }
    }

    /// Правила сняты из списка — их находки больше ни к чему.
    pub fn keep_rules(&mut self, keep: impl Fn(&str) -> bool) {
        self.rules.retain(|rule, _| keep(rule));
    }

    pub fn found(&self, rule: &str) -> Option<&Found> {
        self.rules.get(rule)
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Есть ли в находке правила это соединение — по четвёрке и хозяину, а
    /// не по строке целиком: состояние в строке меняется, соединение — нет.
    pub fn same_connection(left: &Connection, right: &Connection) -> bool {
        ident(left) == ident(right)
    }

    /// Для `status`: правило, сколько соединений и номер находки.
    pub fn summary(&self) -> Vec<(String, u32, u64)> {
        let mut all: Vec<(String, u32, u64)> = self
            .rules
            .iter()
            .map(|(rule, found)| (rule.clone(), found.connections.len() as u32, found.epoch))
            .collect();
        all.sort();
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: Ipv4Addr = Ipv4Addr::new(192, 168, 31, 35);
    const TUNNEL: Ipv4Addr = Ipv4Addr::new(10, 8, 0, 6);
    const TELEGRAM: Ipv4Addr = Ipv4Addr::new(149, 154, 167, 51);

    fn row(local: Ipv4Addr, local_port: u16, remote: Ipv4Addr, pid: u32, state: u32) -> Connection {
        Connection { local, local_port, remote, remote_port: 443, pid, state }
    }

    /// 100 и 101 — под правилом «pkg:tg», 200 — под «pkg:chat», 300 — чужой.
    fn member(pid: u32) -> Option<(String, Option<u64>)> {
        match pid {
            100 | 101 => Some(("pkg:tg".to_owned(), Some(pid as u64 * 1000))),
            200 => Some(("pkg:chat".to_owned(), Some(7))),
            _ => None,
        }
    }

    fn pick(rows: &[Connection], tunneled: &[u16]) -> Vec<Direct> {
        select(rows, HOME, &[TUNNEL], member, |rule| rule == "pkg:tg", |key| tunneled.contains(&key.local_port))
    }

    #[test]
    fn only_live_outward_connections_of_the_rules_family_are_direct() {
        let rows = [
            // Прямое установленное — да. Начатое — нет: у правила, которое
            // без VPN блокируется, это выброшенный перехватом SYN, и наружу
            // не ушло ничего (см. `live`).
            row(HOME, 50001, TELEGRAM, 100, tcptable::ESTABLISHED),
            row(HOME, 50002, TELEGRAM, 101, tcptable::SYN_SENT),
            row(HOME, 50012, TELEGRAM, 101, tcptable::ESTABLISHED),
            // Закрывается или слушает — не в счёт.
            row(HOME, 50003, TELEGRAM, 100, 11),
            row(HOME, 50004, Ipv4Addr::UNSPECIFIED, 100, 2),
            // С адреса туннеля — и так в VPN.
            row(TUNNEL, 50005, TELEGRAM, 100, tcptable::ESTABLISHED),
            // Своя сеть и loopback — их не уводят никогда.
            row(HOME, 50006, Ipv4Addr::new(192, 168, 31, 1), 100, tcptable::ESTABLISHED),
            row(Ipv4Addr::LOCALHOST, 50007, Ipv4Addr::LOCALHOST, 100, tcptable::ESTABLISHED),
            // Уведённое: ядро видит его с домашним адресом.
            row(HOME, 50008, TELEGRAM, 100, tcptable::ESTABLISHED),
            // Чужой процесс и процесс другого правила.
            row(HOME, 50009, TELEGRAM, 300, tcptable::ESTABLISHED),
            row(HOME, 50010, TELEGRAM, 200, tcptable::ESTABLISHED),
            // С другого домашнего адреса (вторая сетевая карта) — не трогаем.
            row(Ipv4Addr::new(192, 168, 1, 5), 50011, TELEGRAM, 100, tcptable::ESTABLISHED),
        ];
        let found = pick(&rows, &[50008]);
        let ports: Vec<u16> = found.iter().map(|direct| direct.connection.local_port).collect();
        assert_eq!(ports, vec![50001, 50012]);
        assert!(found.iter().all(|direct| direct.rule == "pkg:tg"));
        assert_eq!(found[0].born, Some(100_000));
        // Своё правило у другого — его не просили.
        assert!(pick(&rows[10..11], &[]).is_empty());
    }

    #[test]
    fn a_connection_to_an_address_kept_home_is_not_a_finding() {
        let other = Ipv4Addr::new(203, 0, 113, 9);
        let rows = [
            row(HOME, 50001, TELEGRAM, 100, tcptable::ESTABLISHED),
            row(HOME, 50002, other, 100, tcptable::ESTABLISHED),
        ];
        let found = pick(&rows, &[]);
        assert_eq!(found.len(), 2);
        let nets = vpnsplit_core::IpNet::parse_list("149.154.160.0/20").unwrap();
        // Список у своего правила — соединение с адресом из него прямое по
        // слову человека; с прочими адресами — по-прежнему находка.
        let own: HashMap<String, Vec<vpnsplit_core::IpNet>> = [("pkg:tg".to_owned(), nets.clone())].into();
        assert!(kept_home(&found[0], &own) && !kept_home(&found[1], &own));
        // Список чужого правила этому не указ.
        let foreign: HashMap<String, Vec<vpnsplit_core::IpNet>> = [("pkg:chat".to_owned(), nets)].into();
        assert!(!kept_home(&found[0], &foreign));
        assert!(!kept_home(&found[0], &HashMap::new()));
    }

    #[test]
    fn a_member_whose_birth_the_family_does_not_know_is_never_killed() {
        // Родословная не знает времени создания — так и остаётся: спросить
        // его у процесса в миг находки значило бы поверить номеру.
        let rows = [row(HOME, 50001, TELEGRAM, 100, tcptable::ESTABLISHED)];
        let unknown = |_| Some(("pkg:tg".to_owned(), None));
        let found = select(&rows, HOME, &[TUNNEL], unknown, |_| true, |_| false);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].born, None);
        // Сколько бы раз ни перепроверяли — не рвётся.
        assert_eq!(to_kill(&found, &found, |_| Some(100_000)), (Vec::new(), 1));
    }

    #[test]
    fn a_syn_held_while_the_vpn_was_down_is_not_a_direct_connection() {
        // Строгое правило, VPN нет: SYN выброшен, в таблице ядра — SYN_SENT
        // на домашнем адресе. VPN поднялся — находки нет.
        let held = [row(HOME, 50001, TELEGRAM, 100, tcptable::SYN_SENT)];
        assert!(pick(&held, &[]).is_empty());
        // Повтор увели в туннель: та же четвёрка, теперь установлена — и в
        // таблице уведённых. Тоже не находка.
        let led = [row(HOME, 50001, TELEGRAM, 100, tcptable::ESTABLISHED)];
        assert!(pick(&led, &[50001]).is_empty());
    }

    #[test]
    fn a_tunnel_address_is_never_taken_for_home() {
        // Домашним по маршруту оказался адрес туннеля (такого быть не
        // должно — но если случится, рвать соединения VPN нельзя).
        let rows = [row(TUNNEL, 50001, TELEGRAM, 100, tcptable::ESTABLISHED)];
        assert!(select(&rows, TUNNEL, &[TUNNEL], member, |_| true, |_| false).is_empty());
    }

    fn found(port: u16, pid: u32, born: Option<u64>) -> Direct {
        Direct {
            connection: row(HOME, port, TELEGRAM, pid, tcptable::ESTABLISHED),
            rule: "pkg:tg".to_owned(),
            born,
        }
    }

    #[test]
    fn only_what_is_still_direct_and_still_the_same_process_is_killed() {
        let wanted = [
            found(50001, 100, Some(100_000)),
            // Закрылось с тех пор.
            found(50002, 100, Some(100_000)),
            // Номер процесса уже у другого: время создания не то.
            found(50003, 101, Some(101_000)),
            // Время создания не узнали — не рвём вовсе.
            found(50004, 100, None),
        ];
        let fresh = [
            found(50001, 100, Some(100_000)),
            found(50003, 101, Some(101_000)),
            found(50004, 100, Some(100_000)),
        ];
        let created = |pid: u32| match pid {
            100 => Some(100_000),
            101 => Some(555),
            _ => None,
        };
        let (doomed, skipped) = to_kill(&wanted, &fresh, created);
        assert_eq!(doomed.iter().map(|d| d.connection.local_port).collect::<Vec<_>>(), vec![50001]);
        assert_eq!(skipped, 3);
        // Родословная помнит другое время создания — тоже не рвём.
        let other = [found(50001, 100, Some(1))];
        assert_eq!(to_kill(&wanted[..1], &other, created).0.len(), 0);
        // Соединение стало уведённым (или ушло к другому правилу): в свежем
        // отборе его нет — не рвём.
        assert_eq!(to_kill(&wanted[..1], &[], created), (Vec::new(), 1));
    }

    #[test]
    fn a_finding_is_asked_about_once_and_again_only_when_something_new_appears() {
        let rules = ["pkg:tg".to_owned(), "pkg:chat".to_owned()];
        let mut ledger = Ledger::default();
        let first = vec![found(50001, 100, Some(1)), found(50002, 100, Some(1))];
        let changed = ledger.record(&rules, first.clone(), 1_000);
        assert_eq!(changed, vec![("pkg:tg".to_owned(), 2)]);
        let epoch = ledger.found("pkg:tg").unwrap().epoch;
        assert_eq!(epoch, 1_000);
        assert!(ledger.found("pkg:chat").is_none());

        // VPN мигнул: те же соединения (или часть их) — номер прежний, окно
        // не спросит второй раз.
        assert!(ledger.record(&rules, first[..1].to_vec(), 2_000).is_empty());
        assert_eq!(ledger.found("pkg:tg").unwrap().epoch, epoch);
        assert_eq!(ledger.found("pkg:tg").unwrap().connections.len(), 1);

        // Появилось новое — новый номер. Часы отступили — номер всё равно
        // растёт.
        let more = vec![found(50001, 100, Some(1)), found(50009, 101, Some(2))];
        assert_eq!(ledger.record(&rules, more, 500).len(), 1);
        let later = ledger.found("pkg:tg").unwrap().epoch;
        assert!(later > epoch, "{later} > {epoch}");

        // Ничего не нашлось — находка убрана.
        assert!(ledger.record(&rules[..1], Vec::new(), 3_000).is_empty());
        assert!(ledger.is_empty());
    }

    #[test]
    fn a_finding_at_another_rule_does_not_touch_this_one() {
        let mut ledger = Ledger::default();
        ledger.record(&["pkg:tg".to_owned()], vec![found(50001, 100, Some(1))], 1_000);
        // Поднялся VPN другого правила: его находка пустая, но чужую не стирает.
        ledger.record(&["pkg:chat".to_owned()], Vec::new(), 2_000);
        assert_eq!(ledger.summary(), vec![("pkg:tg".to_owned(), 1, 1_000)]);
    }

    #[test]
    fn closed_connections_drop_out_and_the_number_stays() {
        let mut ledger = Ledger::default();
        let rules = ["pkg:tg".to_owned()];
        ledger.record(&rules, vec![found(50001, 100, Some(1)), found(50002, 100, Some(1))], 1_000);
        let rows = [
            row(HOME, 50001, TELEGRAM, 100, tcptable::ESTABLISHED),
            // Порт тот же, но уже закрывается — не живое.
            row(HOME, 50002, TELEGRAM, 100, 11),
        ];
        let stamp = ledger.stamp();
        ledger.prune(&alive(&rows), |_| false, stamp);
        assert_eq!(ledger.summary(), vec![("pkg:tg".to_owned(), 1, 1_000)]);
        // Тот же порт у другого процесса — другое соединение.
        let stamp = ledger.stamp();
        ledger.prune(&alive(&[row(HOME, 50001, TELEGRAM, 999, tcptable::ESTABLISHED)]), |_| false, stamp);
        assert!(ledger.is_empty());

        // Перевод: убранное убирается, правило без соединений уходит.
        ledger.record(&rules, vec![found(50001, 100, Some(1))], 2_000);
        let stamp = ledger.stamp();
        ledger.retain_of("pkg:tg", |direct| direct.connection.local_port != 50001, stamp);
        assert!(ledger.is_empty());
        // Правило сняли из списка — его находка тоже.
        ledger.record(&rules, vec![found(50001, 100, Some(1))], 3_000);
        ledger.keep_rules(|rule| rule != "pkg:tg");
        assert!(ledger.is_empty());
    }

    #[test]
    fn a_connection_that_is_tunnelled_now_is_no_longer_shown_as_direct() {
        // Живая строка — ещё не «прямое»: та же четвёрка теперь в таблице
        // уведённых (повтор начала ушёл в туннель). Чистка по одной
        // живости показывала бы её «мимо VPN» часами.
        let mut ledger = Ledger::default();
        ledger.record(&["pkg:tg".to_owned()], vec![found(50001, 100, Some(1))], 1_000);
        let rows = [row(HOME, 50001, TELEGRAM, 100, tcptable::ESTABLISHED)];
        let stamp = ledger.stamp();
        ledger.prune(&alive(&rows), |key| key.local_port == 50001, stamp);
        assert!(ledger.is_empty());
    }

    #[test]
    fn a_finding_recorded_after_the_table_was_read_survives_the_cleanup() {
        let mut ledger = Ledger::default();
        let rules = ["pkg:tg".to_owned()];
        // Статус взял отметку и прочитал таблицу — соединения в ней ещё нет…
        let read_at = ledger.stamp();
        let rows_then: [Connection; 0] = [];
        // …а тут VPN поднялся, и находка легла.
        ledger.record(&rules, vec![found(50001, 100, Some(1))], 1_000);
        ledger.prune(&alive(&rows_then), |_| false, read_at);
        assert_eq!(ledger.summary(), vec![("pkg:tg".to_owned(), 1, 1_000)]);
        // Так же и перевод: его таблица старше находки — находку не трогает.
        ledger.retain_of("pkg:tg", |_| false, read_at);
        assert_eq!(ledger.summary().len(), 1);
        // Следующая чистка, по таблице новее находки, уже судит её.
        let stamp = ledger.stamp();
        ledger.prune(&alive(&rows_then), |_| false, stamp);
        assert!(ledger.is_empty());
        // Сравнение соединений — по четвёрке и хозяину, не по состоянию.
        let a = row(HOME, 1, TELEGRAM, 7, tcptable::ESTABLISHED);
        assert!(Ledger::same_connection(&a, &Connection { state: 11, ..a }));
        assert!(!Ledger::same_connection(&a, &Connection { pid: 8, ..a }));
    }
}

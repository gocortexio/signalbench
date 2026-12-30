// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The malware check-ins' names on the Voltron device's web server: the
//! sinkhole's nine on port 80 (sinkhole_responder.py,
//! `OT_CHECKIN_SITES`), each also under the servers its malware's published
//! reports name, and the check request's, ported table for table, so every
//! answer is the responder's byte for byte (tests/fixtures/sinkhole_checkins.txt).
//!
//! NOTHING OF A REQUEST IS FOLLOWED.  A name is compared and dropped, never
//! looked up; a target is compared; a body is read and dropped (web.rs); every
//! page is a constant, and nothing of a request comes back in one.  The orders
//! in two of the pages are text to a client that runs none.
//!
//! Departures: a name nobody knows gets what the check request's gets, and an
//! address the default page for Volt Typhoon's request alone, where the
//! sinkhole has a guess by the request's shape or that page; and a method its server
//! has no page for closes the connection unanswered, where the sinkhole has
//! that server's refusal.
//!
//! A '#' is no part of a name or a page: it is taken out before either is
//! used, so that no rule for the malware's own files finds one whole in this
//! binary (techniques/malware_check_ins.rs does the same).

/// `OT_GUARD_HOST`: the name of the request that goes before the published ones.
const GUARD: &str = "signalbench.invalid";
/// `_OT_HEX32`, twice in one target.
const GOODOR: &str = "/otlab.aspx?abc=0123456789abcdef0123456789abcdef&def=otlab&ghi=0123456789abcdef0123456789abcdef";
/// Havex's id: 0 for a digit, w for a letter, a digit or '_', else itself.
const HAVEX_ID: &str = "000000000000000000000000000000wwwwww-00-000-000000000";

const NEUTRAL_PAGE: &str = "<html><body>ok</body></html>";
const GUARD_PAGE: &str =
    "<html><body>signalbench sinkhole: this request arrived at the address it was sent to</body></html>";
/// `DEFAULT_PROFILE`'s.
const DEFAULT_PAGE: &str = "<!DOCTYPE html>\n<html>\n<head>\n<title>Welcome to nginx!</title>\n<style>\n\
    body { width: 35em; margin: 0 auto; font-family: Tahoma, Verdana, Arial, sans-serif; }\n</style>\n</head>\n\
    <body>\n<h1>Welcome to nginx!</h1>\n\
    <p>If you see this page, the nginx web server is successfully installed and working. Further configuration is \
    required.</p>\n<p>For online documentation and support please refer to\n\
    <a href=\"http://nginx.org/\">nginx.org</a>.<br/>\nCommercial support is available at\n\
    <a href=\"http://nginx.com/\">nginx.com</a>.</p>\n<p><em>Thank you for using nginx.</em></p>\n</body>\n</html>\n";
const HAVEX_PAGE: &str =
    "<html><head><mega http#-equiv='otlab'></head><body>No data!<!--havex#havex--></body></html>";
const HAVEX_FRONT_PAGE: &str = "<html>\n<head><title>Welcome</title></head>\n<body>\n<h1>Welcome</h1>\n\
    <p>This site is being updated. Please come back soon.</p>\n</body>\n</html>\n";
const KARAGANY_PAGE: &str = "work:1|down#exec http://ot-lab.invalid/otlab.jpg;\r\n";
const KAPEKA_PAGE: &str = "{\"t0\": \"Execute# command\", \"p\": \"\", \"t1\": \"Read# from file\", \"p\": \"C://otlab\", \
    \"t2\": \"Write# to file\", \"p\": \"C://otlab\", \"t3\": \"Uninstall# backdoor\", \"p\": \"\", \
    \"t4\": \"Launch# process\", \"p\": \"\", \"t5\": \"Launch# payload\", \"p\": \"payload:otlab\", \
    \"t6\": \"Execute# shell command\", \"p\": \"\", \"t7\": \"Upgrade# backdoor\", \"p\": \"backdoor:otlab\"}";

/// A site's server: its Server header, its 404 and the order of its headers.
enum Server {
    /// `_ot_nginx`; one that still wrote a colour on its pages, or not.
    Nginx(&'static str, bool),
    /// `_ot_lighttpd`, the one that has an answer to OPTIONS.
    Lighttpd(&'static str),
}
use Server::{Lighttpd, Nginx};

/// One name's site (`_ot_site`).
struct Site {
    /// For the device's report.
    whose: &'static str,
    /// The name of ours, before ".t1071.signalbench.sigre.xyz".
    own: &'static str,
    /// `OT_CHECKIN_PUBLISHED`.
    published: &'static [&'static str],
    server: Server,
    /// Method, target, page.  Havex's target is a shape (`is`).
    pages: &'static [(&'static str, &'static str, &'static str)],
}

const SITES: [Site; 9] = [
    Site {
        whose: "Havex",
        own: "havex",
        published: &["www.jklgdf#789dh43.com"],
        server: Nginx("nginx/1.4.6 (Ubuntu)", true),
        pages: &[("GET", HAVEX_ID, HAVEX_PAGE)],
    },
    Site {
        whose: "Stuxnet",
        own: "stuxnet",
        published: &["www.mypremier#futbol.com", "www.todays#futbol.com"],
        server: Nginx("nginx/0.7.65", true),
        pages: &[("GET", "/index.php?data=66a96e280123456789abcdef0123456789abcdef", NEUTRAL_PAGE)],
    },
    Site {
        whose: "BlackEnergy",
        own: "blackenergy",
        published: &["46.165.#222.28", "95.143.#193.131", "psam#tek.cn"],
        server: Nginx("nginx/1.6.2", true),
        pages: &[
            ("POST", "/getcfg.php", NEUTRAL_PAGE),
            ("POST", "/otlab.php", NEUTRAL_PAGE),
            ("GET", "/dirconf/check.php", NEUTRAL_PAGE),
            ("POST", "/otlab/stat.php", NEUTRAL_PAGE),
        ],
    },
    Site {
        whose: "TeleBots",
        own: "telebots",
        published: &["93.190.#137.212", "95.141.#37.3", "80.233.#134.147"],
        server: Nginx("nginx/1.10.2", true),
        pages: &[("POST", "/Hello", NEUTRAL_PAGE), ("POST", "/", NEUTRAL_PAGE), ("POST", "/otlab", NEUTRAL_PAGE)],
    },
    Site {
        whose: "Dragonfly",
        own: "dragonfly",
        published: &["93.171.#216.118", "176.53.#11.130", "184.154.#150.66"],
        server: Lighttpd("lighttpd/1.4.35"),
        pages: &[
            ("POST", "/check_value.php", KARAGANY_PAGE),
            ("GET", GOODOR, NEUTRAL_PAGE),
            ("OPTIONS", "/ame_icon.png", NEUTRAL_PAGE),
        ],
    },
    Site {
        whose: "VPNFilter",
        own: "vpnfilter",
        published: &["103.6.#146.194", "toknow#all.com"],
        server: Nginx("nginx/1.12.2", true),
        pages: &[("GET", "/otlab", NEUTRAL_PAGE)],
    },
    Site {
        whose: "Volt Typhoon",
        own: "volttyphoon",
        published: &[],
        server: Nginx("nginx/1.22.1", false),
        pages: &[("GET", "/otlab", NEUTRAL_PAGE)],
    },
    Site {
        whose: "Kapeka",
        own: "kapeka",
        published: &["88.80.#148.65"],
        server: Nginx("nginx/1.24.0", false),
        pages: &[("GET", "/kapeka", KAPEKA_PAGE)],
    },
    Site {
        whose: "Hades",
        own: "hades",
        published: &["find#updatems.com"],
        server: Nginx("nginx/1.14.0 (Ubuntu)", true),
        pages: &[("GET", "/check/index", NEUTRAL_PAGE)],
    },
];

/// The check request's, and that of a name nobody knows.
const NOBODYS: Site = Site {
    whose: "",
    own: "",
    published: &[],
    server: Nginx("nginx/1.18.0 (Ubuntu)", false),
    pages: &[("GET", "/", GUARD_PAGE)],
};

/// An address nobody published: the device's own, in Volt Typhoon's second.
const AN_ADDRESS: Site = Site { pages: &[("GET", "/otlab", DEFAULT_PAGE)], ..NOBODYS };

/// Whether `target` is the page's: the same text, or Havex's id in its shape.
fn is(page: &str, target: &str) -> bool {
    if page != HAVEX_ID {
        return target == page;
    }
    let id = target.strip_prefix("/index.php?id=").unwrap_or_default();
    id.len() == page.len()
        && id.bytes().zip(page.bytes()).all(|(b, shape)| match shape {
            b'0' => b.is_ascii_digit(),
            b'w' => b.is_ascii_alphanumeric() || b == b'_',
            _ => b == shape,
        })
}

impl Site {
    fn is_named(&self, host: &str) -> bool {
        let own = host.strip_suffix(".t1071.signalbench.sigre.xyz");
        own == Some(self.own) || self.published.iter().any(|name| name.replace('#', "") == host)
    }

    /// `_ot_checkin_answer`: the page, if it is no 404.
    fn page(&self, method: &str, target: &str) -> Option<String> {
        let asked = if method == "HEAD" { "GET" } else { method };
        let path = target.split('?').next().unwrap_or_default();
        let front = self.own == "havex" && ["/", "/index.php"].contains(&path);
        let page = self.pages.iter().find(|(method, page, _)| *method == asked && is(page, target)).map(|(.., page)| *page);
        page.or(front.then_some(HAVEX_FRONT_PAGE)).map(|page| page.replace('#', ""))
    }
}

/// The answer to one request for `host` (in small letters, without a port),
/// and what it was, for the device's report; None for what is not taken.
pub(super) fn answer(host: &str, method: &str, target: &str, date: &str) -> Option<(String, Vec<u8>)> {
    let known = SITES.iter().find(|site| site.is_named(host));
    // web.rs cuts a Host at its first ':', so of an IPv6 one this is left
    let an_address = host.parse::<std::net::Ipv4Addr>().is_ok() || host.starts_with('[');
    let site = known.unwrap_or(if an_address { &AN_ADDRESS } else { &NOBODYS });
    let options = method == "OPTIONS";
    let taken = match site.server {
        Nginx(..) => ["GET", "HEAD", "POST"].contains(&method),
        Lighttpd(_) => ["GET", "HEAD", "POST", "OPTIONS"].contains(&method),
    };
    if host.is_empty() || !taken {
        return None;
    }
    let page = site.page(method, target);
    let (code, status) = if page.is_some() { (200, "200 OK") } else { (404, "404 Not Found") };
    let allow = if options && code == 200 { "Allow: OPTIONS, GET, HEAD, POST\r\n" } else { "" };
    let page = page.unwrap_or_else(|| site.server.not_found());
    let of_the_page = format!("Content-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n", page.len());
    let headers = match site.server {
        Nginx(server, _) => format!("Server: {server}\r\nDate: {date}\r\n{of_the_page}"),
        Lighttpd(server) => format!("{allow}{of_the_page}Date: {date}\r\nServer: {server}\r\n"),
    };
    let body = if method == "HEAD" { "" } else { &page };
    let what = match known {
        Some(site) => format!("{} page, {code}", site.whose),
        None if host == GUARD => format!("check request, {code}"),
        None if an_address => format!("an address for a name, {code}"),
        None => format!("unknown name, {code}"),
    };
    Some((what, format!("HTTP/1.0 {status}\r\n{headers}\r\n{body}").into_bytes()))
}

impl Server {
    /// `_nginx_error_page` and `_lighttpd_page` for a 404.
    fn not_found(&self) -> String {
        match self {
            Nginx(server, colour) => format!(
                "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body{}>\r\n<center><h1>404 Not Found</h1></center>\r\n\
                 <hr><center>{server}</center>\r\n</body>\r\n</html>\r\n",
                if *colour { " bgcolor=\"white\"" } else { "" }
            ),
            Lighttpd(_) => "<?xml version=\"1.0\" encoding=\"iso-8859-1\"?>\n\
                <!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\"\n         \
                \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd\">\n\
                <html xmlns=\"http://www.w3.org/1999/xhtml\" xml:lang=\"en\" lang=\"en\">\n <head>\n  \
                <title>404 - Not Found</title>\n </head>\n <body>\n  <h1>404 - Not Found</h1>\n </body>\n</html>\n"
                .to_string(),
        }
    }
}

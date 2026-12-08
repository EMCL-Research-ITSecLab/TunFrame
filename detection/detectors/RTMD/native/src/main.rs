//! Synchronous stdin/stdout adapter; no detector logic is implemented here.
use std::{cell::RefCell, collections::HashSet, io::{self, BufRead, Write}, net::IpAddr, rc::Rc};
use color_eyre::eyre::{bail, eyre};
use serde::Deserialize;
use serde_json::{json, Value};
use tunframe_rtmd::{
    allowlist::{AllowList, AllowMode, HomogeneousAllowLists, PlainAllowList},
    cache::SimulatedTimeToIdleCache,
    dataset::{DatumParser, IntermediateDatum},
    domain::StaticDomainParser,
    method::{AlertSummary, DetectionMethod, bfcms::{Bfcms, BfcmsMethod}},
};

type Method = BfcmsMethod<SimulatedTimeToIdleCache<Bfcms>>;

#[derive(Clone)]
struct Lists {
    fixed: Rc<HomogeneousAllowLists<PlainAllowList, 3>>,
    framework: Rc<RefCell<HashSet<String>>>,
}
impl AllowList for Lists {
    fn contains(&self, domain: &str, suffix: &str) -> bool {
        if self.fixed.contains(domain, suffix) { return true; }
        // TunFrame's canonical eTLD+1 allowlist also covers more-specific
        // attribution domains created by the authors' CDN suffix extensions.
        let name = domain.to_ascii_lowercase();
        let entries = self.framework.borrow();
        entries.contains(&name) || name.match_indices('.').any(|(i, _)| entries.contains(&name[i+1..]))
    }
    fn mutable(&self) -> bool { true }
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request {
    Init { threshold: f64, reset_ms: u64, suffix_lists: Vec<String>,
           popularity: Option<String>, internal: String, manual: String },
    Query { name: String, client: IpAddr, timestamp_ms: u64 },
    Allowlist { domains: Vec<String> },
    Reset,
}

struct Engine {
    parser: StaticDomainParser,
    lists: Lists,
    threshold: u32,
    reset_ms: u64,
    method: Method,
}
impl Engine {
    fn new(threshold: f64, reset_ms: u64, suffixes: Vec<String>, popularity: Option<String>,
           internal: String, manual: String) -> color_eyre::Result<Self> {
        let raw = threshold * reset_ms as f64 / 1000.;
        if !threshold.is_finite() || threshold <= 0. || reset_ms == 0 || reset_ms > u32::MAX as u64
            || raw < 1. || raw > u32::MAX as f64 { bail!("Invalid threshold/reset interval"); }
        let parser = StaticDomainParser::new(suffixes.iter().map(String::as_str))?;
        let popular = match popularity {
            Some(path) => PlainAllowList::load_tranco_csv(path)?,
            None => PlainAllowList::empty(),
        };
        let lists = Lists {
            fixed: Rc::new(HomogeneousAllowLists::new([
                popular, PlainAllowList::load(internal, AllowMode::Suffix)?,
                PlainAllowList::load(manual, AllowMode::Domain)?,
            ])),
            framework: Rc::new(RefCell::new(HashSet::new())),
        };
        // Match upstream CLI's truncating per-second -> per-interval conversion.
        let threshold = raw as u32;
        let method = Method::new(threshold, reset_ms, lists.clone(), false, true);
        Ok(Self { parser, lists, threshold, reset_ms, method })
    }
    fn query(&mut self, name: String, client: IpAddr, timestamp_ms: u64) -> color_eyre::Result<Value> {
        if timestamp_ms > i64::MAX as u64 - 2 * self.reset_ms { bail!("Timestamp out of range"); }
        let input = IntermediateDatum { full: name, client, timestamp_ms };
        let datum = match self.parser.parse(&input) {
            Ok(datum) => datum,
            Err(_) => return Ok(json!({"invalid": true})),
        };
        let domain = datum.domain.to_owned();
        let subdomain = datum.subdomain.to_owned();
        let (alert, value) = self.method.process_single(datum)?;
        let alert = alert.map(|alert| json!({
            "client": client, "timestamp_ms": timestamp_ms, "total": alert.total,
            "top_domains": alert.domains().map(|(domain, units)| json!({"domain": domain, "units": units})).collect::<Vec<_>>(),
        }));
        Ok(json!({"alert": alert, "value": value, "domain": domain, "subdomain": subdomain}))
    }
}

fn dispatch(request: Request, engine: &mut Option<Engine>) -> color_eyre::Result<Value> {
    if let Request::Init { threshold, reset_ms, suffix_lists, popularity, internal, manual } = request {
        *engine = Some(Engine::new(threshold, reset_ms, suffix_lists, popularity, internal, manual)?);
        return Ok(json!({"ready": true}));
    }
    let engine = engine.as_mut().ok_or_else(|| eyre!("Initialize the worker first"))?;
    match request {
        Request::Query { name, client, timestamp_ms } => engine.query(name, client, timestamp_ms),
        Request::Allowlist { domains } => {
            *engine.lists.framework.borrow_mut() = domains.into_iter().map(|x| x.to_ascii_lowercase()).collect();
            Ok(json!({"ok": true}))
        },
        Request::Reset => {
            engine.method = Method::new(engine.threshold, engine.reset_ms, engine.lists.clone(), false, true);
            Ok(json!({"ok": true}))
        },
        Request::Init { .. } => unreachable!(),
    }
}

fn main() -> color_eyre::Result<()> {
    let mut engine = None;
    let mut output = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let result = serde_json::from_str::<Request>(&line?).map_err(Into::into)
            .and_then(|request| dispatch(request, &mut engine));
        let reply = match result { Ok(value) => value, Err(error) => json!({"error": format!("{error:#}")}) };
        serde_json::to_writer(&mut output, &reply)?;
        writeln!(output)?;
        output.flush()?;
    }
    Ok(())
}

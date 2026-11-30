//! `irule`: run a rule, or schedule it on the delay queue.

use std::fs;

use anyhow::{bail, Context, Result};
use clap::Parser;
use rods_core::{ExecRuleRequest, ScheduleDelayRuleRequest};

use crate::api::ApiClient;

/// Run a rule: `irule [-d <delay_secs>] [--freq '<spec>'] [-F <file> | <rule_text>] [inputs]`.
#[derive(Parser)]
pub struct Args {
    /// Schedule on the delay queue, this many seconds from now
    #[arg(short = 'd', long = "delay")]
    delay: Option<i64>,
    /// Repeat frequency (implies -d 0)
    #[arg(long = "freq", visible_alias = "frequency")]
    frequency: Option<String>,
    /// Delay rule priority
    #[arg(long)]
    priority: Option<String>,
    /// Read the rule from a file; every argument is then an input `*name=value`
    #[arg(short = 'F')]
    file: Option<String>,
    /// Rule engine instance; there is one engine, so ignored
    #[arg(short = 'r')]
    _instance: Option<String>,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 's', hide = true)]
    _s: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 't', hide = true)]
    _t: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 'v', hide = true)]
    _v: bool,
    /// Accepted for iCommands compatibility; ignored
    #[arg(short = 'l', hide = true)]
    _l: bool,
    /// Rule text, then `%`-separated inputs and outputs (or the inputs, with -F)
    args: Vec<String>,
}

pub async fn run(args: Args) -> Result<()> {
    let api = ApiClient::from_session()?;
    let delay_secs = args.delay.or(args.frequency.as_ref().map(|_| 0));
    let pos = args.args;
    let from_file = args.file.is_some();
    let rule_text = if let Some(f) = args.file {
        fs::read_to_string(&f).with_context(|| format!("read rule file {f}"))?
    } else if let Some(text) = pos.first() {
        text.clone()
    } else {
        bail!("usage: irule [-d <delay_secs>] [--freq '<spec>'] [-F <file> | <rule_text>]");
    };
    // Like iRODS irule: INPUT/OUTPUT lines of a rule file declare parameters; INPUT
    // defaults are overridden by `*name=value` arguments (with -F every argument is one,
    // otherwise the second argument holds `%`-separated inputs).
    let (rule_text, mut params) = split_rule_io(&rule_text);
    let overrides: Vec<String> = if from_file {
        pos
    } else {
        pos.get(1)
            .map(|s| s.split('%').map(str::to_string).collect())
            .unwrap_or_default()
    };
    for o in overrides {
        if let Some((k, v)) = o.split_once('=') {
            let k = k.trim().to_string();
            if !k.starts_with('*') {
                continue;
            }
            match params.iter_mut().find(|(n, _)| *n == k) {
                Some(p) => p.1 = v.trim().to_string(),
                None => params.push((k, v.trim().to_string())),
            }
        }
    }

    if let Some(delay) = delay_secs {
        let info = api
            .schedule_delay_rule(&ScheduleDelayRuleRequest {
                rule_name: rule_text.lines().next().unwrap_or("rule").to_string(),
                rule_body: rule_text,
                delay_seconds: delay,
                frequency: args.frequency.unwrap_or_default(),
                priority: args.priority.unwrap_or_default(),
            })
            .await?;
        println!(
            "Scheduled delay rule id={} (next_run={}, freq='{}')",
            info.rule_exec_id, info.next_run_at, info.exe_frequency
        );
    } else {
        let out = api
            .exec_rule(&ExecRuleRequest {
                rule_text,
                args: Vec::new(),
                params,
            })
            .await?;
        if !out.stdout.is_empty() {
            print!("{}", out.stdout);
        }
        if !out.stderr.is_empty() {
            eprint!("{}", out.stderr);
        }
        if out.status != 0 {
            bail!("rule exited with status {}", out.status);
        }
    }
    Ok(())
}

/// Strip the INPUT/OUTPUT lines of an iRODS rule file and return the INPUT defaults.
fn split_rule_io(text: &str) -> (String, Vec<(String, String)>) {
    let mut body = Vec::new();
    let mut params = Vec::new();
    for line in text.lines() {
        let t = line.trim_start();
        let upper = t.get(..7).map(str::to_ascii_uppercase).unwrap_or_default();
        if upper.starts_with("INPUT ") || upper.starts_with("INPUT\t") {
            for part in split_outside_quotes(&t[6..], ',') {
                let part = part.trim();
                if let Some((k, v)) = part.split_once('=') {
                    if k.trim().starts_with('*') {
                        params.push((k.trim().to_string(), v.trim().to_string()));
                    }
                }
            }
        } else if upper.starts_with("OUTPUT ") || upper.starts_with("OUTPUT\t") {
            continue;
        } else {
            body.push(line);
        }
    }
    (body.join("\n"), params)
}

fn split_outside_quotes(s: &str, sep: char) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut quote: Option<char> = None;
    for c in s.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == sep => {
                out.push(String::new());
                continue;
            }
            _ => {}
        }
        out.last_mut().expect("non-empty").push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_input_and_output_lines_from_a_rule_file() {
        let text = "main { writeLine(\"stdout\", *a) }\nINPUT *a=\"x,y\", *b=2\nOUTPUT ruleExecOut";
        let (body, params) = split_rule_io(text);
        assert_eq!(body, "main { writeLine(\"stdout\", *a) }");
        assert_eq!(
            params,
            vec![
                ("*a".to_string(), "\"x,y\"".to_string()),
                ("*b".to_string(), "2".to_string())
            ]
        );
    }
}

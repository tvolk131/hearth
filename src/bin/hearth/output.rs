use std::io::{self, Write};

use anyhow::Result;
use hearth::control::protocol::Response;
use serde_json::Value;

pub(super) fn clean(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                '�'
            } else {
                c
            }
        })
        .collect()
}

fn label(key: &str) -> String {
    clean(key)
        .split('_')
        .map(|s| match s {
            "id" => "ID",
            "vm" => "VM",
            "vms" => "VMs",
            "mib" => "MiB",
            "sha256" => "SHA-256",
            _ => s,
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn scalar(value: &Value) -> String {
    match value {
        Value::Null => "—".into(),
        Value::String(s) => clean(s),
        Value::Bool(true) => "yes".into(),
        Value::Bool(false) => "no".into(),
        _ => value.to_string(),
    }
}

fn columns(row: &Value) -> Option<&'static [(&'static str, &'static str)]> {
    if row.get("operation_id").is_some() && row.get("status").is_some() {
        Some(&[
            ("STATUS", "status"),
            ("KIND", "kind"),
            ("VM", "vm_id"),
            ("OWNER", "owner"),
            ("STEP", "step"),
            ("OPERATION ID", "operation_id"),
        ])
    } else if row.get("vm_id").is_some() && row.get("disk_mib").is_some() {
        Some(&[
            ("VM", "vm_id"),
            ("NAME", "name"),
            ("OWNER", "owner"),
            ("STATE", "state"),
            ("CORES", "cores"),
            ("RAM MiB", "memory_mib"),
            ("DISK MiB", "disk_mib"),
        ])
    } else if row.get("endpoint_id").is_some() && row.get("revoked").is_some() {
        Some(&[
            ("USER", "user_id"),
            ("LABEL", "label"),
            ("REVOKED", "revoked"),
            ("ENDPOINT ID", "endpoint_id"),
        ])
    } else if row.get("vm_id").is_some() && row.get("username").is_some() {
        Some(&[
            ("VM", "vm_id"),
            ("ADDRESS", "address"),
            ("LOGIN", "username"),
        ])
    } else if row.get("image_sha256").is_some() && row.get("default_user").is_some() {
        Some(&[
            ("IMAGE", "label"),
            ("OS", "os_version"),
            ("LOGIN", "default_user"),
            ("MIN MiB", "min_disk_mib"),
            ("SHA-256", "image_sha256"),
        ])
    } else if row.get("user_id").is_some() && row.get("role").is_some() {
        Some(&[
            ("USER", "user_id"),
            ("ROLE", "role"),
            ("STATE", "state"),
            ("READY", "ready"),
            ("REV", "policy_revision"),
            ("DISK MiB", "budget_mib"),
            ("CORES", "max_cores"),
            ("VMs", "max_vms"),
        ])
    } else {
        None
    }
}

fn table(
    out: &mut dyn Write,
    indent: &str,
    rows: &[Value],
    columns: &[(&str, &str)],
) -> Result<()> {
    let mut lines = vec![
        columns
            .iter()
            .map(|(title, _)| title.to_string())
            .collect::<Vec<_>>(),
    ];
    for row in rows {
        lines.push(
            columns
                .iter()
                .map(|(_, key)| match row.get(*key) {
                    None if *key == "policy_revision" => "0".into(),
                    None if *key == "state" && row.get("role").is_some() => "active".into(),
                    _ => scalar(&row[*key]),
                })
                .collect(),
        );
    }
    let mut widths = vec![0; columns.len()];
    for line in &lines {
        for (width, cell) in widths.iter_mut().zip(line) {
            *width = (*width).max(cell.chars().count().min(80));
        }
    }
    for line in lines {
        write!(out, "{indent}")?;
        for (i, cell) in line.iter().enumerate() {
            if i + 1 == line.len() {
                writeln!(out, "{cell}")?;
            } else {
                write!(out, "{cell:<width$}  ", width = widths[i])?;
            }
        }
    }
    Ok(())
}

fn dashboard(out: &mut dyn Write, value: &Value) -> Result<()> {
    let account = &value["identity"];
    writeln!(
        out,
        "{} ({})    {}    environment {}",
        scalar(&account["user_id"]),
        scalar(&account["role"]),
        scalar(&value["backend"]),
        scalar(&value["environment"])
    )?;
    budget(out, &value["budget"])?;
    for key in [
        "vms",
        "guest_access",
        "operations",
        "users",
        "devices",
        "disk_shrinks",
        "storage_allocations",
        "imported_vms",
        "capabilities",
    ] {
        if let Some(rows) = value[key].as_array()
            && (!rows.is_empty() || key == "vms")
        {
            writeln!(out, "\n{} ({})", label(key).to_uppercase(), rows.len())?;
            render(out, &value[key], "")?;
        }
        if key == "operations"
            && let Some(count) = value["omitted_operations"].as_u64()
        {
            writeln!(
                out,
                "{count} more operations available via hearth operations"
            )?;
        }
    }
    Ok(())
}

fn budget(out: &mut dyn Write, value: &Value) -> Result<()> {
    writeln!(
        out,
        "Disk       {} of {} MiB allocated, {} MiB free",
        scalar(&value["allocated_mib"]),
        scalar(&value["budget_mib"]),
        scalar(&value["remaining_mib"])
    )?;
    writeln!(
        out,
        "Memory     {} MiB allocated, {} MiB minimum",
        scalar(&value["memory_allocated_mib"]),
        scalar(&value["min_memory_allocated_mib"])
    )?;
    writeln!(
        out,
        "CPU        {} cores allocated",
        scalar(&value["cores_allocated"])
    )?;
    Ok(())
}

fn render(out: &mut dyn Write, value: &Value, indent: &str) -> Result<()> {
    match value {
        Value::Array(items) if items.is_empty() => writeln!(out, "{indent}No entries.")?,
        Value::Array(items) => {
            if let Some(columns) = columns(&items[0]) {
                return table(out, indent, items, columns);
            }
            for (i, item) in items.iter().enumerate() {
                if i > 0 && item.is_object() {
                    writeln!(out)?;
                }
                render(out, item, indent)?;
            }
        }
        Value::Object(fields) if fields.contains_key("identity") && fields.contains_key("vms") => {
            dashboard(out, value)?;
        }
        Value::Object(fields)
            if fields.contains_key("remaining_mib") && fields.contains_key("cores_allocated") =>
        {
            budget(out, value)?;
        }
        Value::Object(fields) => {
            for (key, field) in fields {
                let label = label(key);
                if field.is_array() || field.is_object() {
                    writeln!(out, "{indent}{}", label.to_uppercase())?;
                    render(out, field, &format!("{indent}  "))?;
                } else if !field.is_null() {
                    writeln!(out, "{indent}{label:<22}  {}", scalar(field))?;
                }
            }
            if fields.contains_key("user_id")
                && fields.contains_key("role")
                && !fields.contains_key("policy_revision")
            {
                writeln!(out, "{indent}{:<22}  0", "policy revision")?;
            }
            if let Some(id) = value["operation_id"].as_str() {
                match value["status"].as_str() {
                    Some("queued" | "running") => writeln!(
                        out,
                        "Follow with hearth operations wait --operation-id {}",
                        clean(id)
                    )?,
                    Some("blocked") => writeln!(
                        out,
                        "Review with hearth operations inspect --operation-id {}",
                        clean(id)
                    )?,
                    _ => {}
                }
            }
        }
        _ => writeln!(out, "{indent}{}", scalar(value))?,
    }
    Ok(())
}

pub(super) fn local(human: bool, value: &Value) -> Result<bool> {
    let mut out = io::stdout().lock();
    if human {
        render(&mut out, value, "")?;
    } else {
        writeln!(out, "{value}")?;
    }
    Ok(true)
}

pub(super) fn response(human: bool, response: &Response) -> Result<bool> {
    if !human {
        writeln!(
            io::stdout().lock(),
            "{}",
            serde_json::to_string_pretty(response)?
        )?;
    } else if response.ok {
        render(
            &mut io::stdout().lock(),
            response.result.as_ref().unwrap_or(&Value::Null),
            "",
        )?;
    } else if let Some(error) = &response.error {
        eprintln!("{}: {}", clean(&error.code), clean(&error.message));
    } else {
        eprintln!("controller rejected the request");
    }
    Ok(response.ok)
}

pub(super) fn onboarding(human: bool, response: Response) -> Result<bool> {
    if let (true, Some(result)) = (response.ok, &response.result) {
        local(human, result)
    } else {
        self::response(human, &response)
    }
}

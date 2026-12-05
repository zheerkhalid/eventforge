//! What the four numbers after a stop code mean, in plain words, for the
//! common stop codes. Written for EventForge from the public stop code
//! reference; values that are only useful to a debugger are called
//! "internal detail".

/// Meanings of parameters 1..4 for a stop code (the `0x1000_00xx` variants
/// map to their base code).
pub fn meanings(code: u32) -> Option<[&'static str; 4]> {
    let code = if code & 0xF000_0000 == 0x1000_0000 {
        code & 0x0FFF_FFFF
    } else {
        code
    };
    const READ_WRITE: &str = "What it tried: 0 = read, 1 = write, 8 = run code";
    Some(match code {
        0x0A | 0xD1 | 0xD5 => [
            "The memory address that was used",
            "The priority level (IRQL) at that moment",
            READ_WRITE,
            "Address of the code that did it",
        ],
        0xC5 => [
            "The memory address that was used",
            "The priority level (IRQL) at that moment",
            READ_WRITE,
            "Address of the code that did it",
        ],
        0x1E => [
            "The error code (exception)",
            "Address of the code where it happened",
            "Error detail",
            "Error detail (often the address that was used)",
        ],
        0x7E | 0x8E => [
            "The error code (exception)",
            "Address of the code where it happened",
            "Where the error record was saved (internal detail)",
            "Where the processor state was saved (internal detail)",
        ],
        0x3B => [
            "The error code (exception)",
            "Address of the code where it happened",
            "Where the processor state was saved (internal detail)",
            "Usually 0",
        ],
        0x50 => [
            "The memory address that was used",
            "What it tried: 0 or 2 = read, 1 or 3 = write, 10 = run code",
            "Address of the code that did it (0 if not known)",
            "Kind of fault (internal detail)",
        ],
        0x7A => [
            "Kind of page entry (internal detail)",
            "Why reading from the disk failed (error status)",
            "Internal detail",
            "The address that could not be read in",
        ],
        0x77 => [
            "Why reading from the disk failed (error status)",
            "Internal detail",
            "Internal detail",
            "Internal detail",
        ],
        0x7F => [
            "Kind of processor trap: 8 = double fault (often a stack overflow or hardware), 0 = divide by zero",
            "Internal detail",
            "Internal detail",
            "Internal detail",
        ],
        0x9F => [
            "Kind of failure: 3 = a device took too long to change its power state",
            "The device involved (internal address)",
            "Internal detail",
            "The request that got stuck (internal address)",
        ],
        0xA0 => [
            "Kind of power failure",
            "Internal detail",
            "Internal detail",
            "Internal detail",
        ],
        0xC2 => [
            "Kind of mistake the driver made with borrowed memory",
            "Internal detail",
            "Internal detail",
            "Internal detail",
        ],
        0xC4 => [
            "Which Driver Verifier rule was broken",
            "Internal detail",
            "Internal detail",
            "Internal detail",
        ],
        0xEF => [
            "The process that ended (internal address)",
            "0 = a process ended, 1 = a thread ended",
            "Internal detail",
            "Internal detail",
        ],
        0xF4 => [
            "Kind of object: 3 = a process, 4 = a thread",
            "The object that ended (internal address)",
            "Its name (internal address)",
            "Explanation text (internal address)",
        ],
        0xFC => [
            "The address it tried to run code at",
            "Page details (internal)",
            "Internal detail",
            "Internal detail",
        ],
        0x101 => [
            "The time limit, in clock ticks",
            "Usually 0",
            "The stuck processor's data (internal address)",
            "Number of the processor that stopped responding",
        ],
        0x116 => [
            "Graphics driver context (internal address)",
            "Address inside the graphics driver that stopped responding",
            "Error status (0 if none)",
            "Internal detail",
        ],
        0x117 => [
            "Graphics driver context (internal address)",
            "Address inside the graphics driver that stopped responding",
            "Internal detail",
            "Internal detail",
        ],
        0x124 => [
            "Kind of hardware error: 0 = the processor reported it",
            "Address of the hardware error record",
            "Detail from the hardware",
            "Detail from the hardware",
        ],
        0x133 => [
            "0 = one task ran too long, 1 = the processor was busy too long overall",
            "How long it ran, in clock ticks",
            "The time limit, in clock ticks",
            "Internal detail",
        ],
        0x139 => [
            "Kind of damage found (3 = a broken list in memory)",
            "Where the processor state was saved (internal detail)",
            "Where the error record was saved (internal detail)",
            "Usually 0",
        ],
        0x154 => [
            "Internal detail",
            "Internal detail",
            "Internal detail",
            "Internal detail",
        ],
        0x1A => [
            "Kind of memory problem (a code the memory manager uses)",
            "Detail for that kind",
            "Detail for that kind",
            "Detail for that kind",
        ],
        0x19 => [
            "Kind of damage found",
            "Detail for that kind",
            "Detail for that kind",
            "Detail for that kind",
        ],
        _ => return None,
    })
}

/// A short explanation of a parameter's value where one helps: the
/// exception code of crash stop codes, the read/write flag, the 0x9F kind.
pub fn value_note(code: u32, index: usize, value: u64) -> Option<String> {
    let code = if code & 0xF000_0000 == 0x1000_0000 {
        code & 0x0FFF_FFFF
    } else {
        code
    };
    match (code, index) {
        (0x1E | 0x7E | 0x8E | 0x3B, 0) => {
            let c = value as u32;
            super::exception(c).map(|e| {
                if e.name.is_empty() {
                    first_sentence(e.meaning).to_string()
                } else {
                    format!("{} ({})", e.name, first_sentence(e.meaning))
                }
            })
        }
        (0x0A | 0xD1 | 0xD5 | 0xC5, 2) => Some(
            match value {
                0 => "it tried to read",
                1 => "it tried to write",
                8 => "it tried to run code there",
                _ => return None,
            }
            .into(),
        ),
        (0x7A | 0x77, 1) | (0x77, 0) => {
            let c = value as u32;
            match c {
                0xC000_009C => Some("bad block on the disk".into()),
                0xC000_009D => {
                    Some("the disk was not reachable (cable, controller or failing disk)".into())
                }
                0xC000_0185 => {
                    Some("the disk did not answer properly (cable or controller)".into())
                }
                0xC000_016A => Some("the disk had a bad block".into()),
                0xC000_000E => Some("the disk was gone".into()),
                _ => None,
            }
        }
        (0x9F, 0) => match value {
            3 => Some("a device took too long to change its power state".into()),
            4 => Some("Windows' power manager waited too long".into()),
            _ => None,
        },
        (0x133, 0) => match value {
            0 => Some("one task ran too long".into()),
            1 => Some("the processor was busy too long overall".into()),
            _ => None,
        },
        (0x7F, 0) => match value {
            8 => Some("double fault: often a stack overflow in a driver, or hardware".into()),
            0 => Some("divide by zero".into()),
            _ => None,
        },
        _ => None,
    }
}

fn first_sentence(s: &str) -> &str {
    match s.find(". ") {
        Some(i) => &s[..i],
        None => s.trim_end_matches('.'),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_codes_have_four_meanings() {
        let m = meanings(0xD1).unwrap();
        assert!(m[3].contains("code"));
        assert_eq!(meanings(0x1000_007E), meanings(0x7E));
        assert!(meanings(0x0BAD_C0DE).is_none());
    }

    #[test]
    fn value_notes() {
        assert_eq!(value_note(0xD1, 2, 1).as_deref(), Some("it tried to write"));
        assert!(value_note(0xD1, 2, 5).is_none());
        assert!(value_note(0x9F, 0, 3).unwrap().contains("power"));
        assert!(value_note(0x7A, 1, 0xC000_009D).unwrap().contains("disk"));
        // The exception code of a 0x7E is explained from the crash code list.
        if crate::kb::exception(0xC000_0005).is_some() {
            assert!(value_note(0x1000_007E, 0, 0xFFFF_FFFF_C000_0005).is_some());
        }
    }
}

use super::*;
pub fn run(program: &str, args: &[&str], data: &[u8], cancel: &AtomicBool) -> Result<String> {
    crate::process::run(std::process::Command::new(program).args(args), data, cancel)
}
pub fn scan(img: &RgbaImage, cancel: &AtomicBool) -> Result<Vec<Finding>> {
    let text = run(
        "tesseract",
        &["stdin", "stdout", "-l", "eng", "--psm", "6", "tsv"],
        &png(img)?,
        cancel,
    )?;
    if !text.starts_with("level\t") {
        return Err("Invalid or excessive OCR output");
    }
    parse_words(&text, img.width(), img.height())
}

struct Word {
    start: usize,
    end: usize,
    area: Rect,
    uncertain: bool,
}
fn collect_line(text: &str, words: &[Word], hits: &mut Vec<Finding>) -> Result<()> {
    for mut h in detect::find(text) {
        let mut x = u32::MAX;
        let mut y = u32::MAX;
        let (mut right, mut bottom) = (0, 0);
        for word in words
            .iter()
            .filter(|w| w.start < h.start + h.value.len() && w.end > h.start)
        {
            let r = word.area;
            x = x.min(r.x);
            y = y.min(r.y);
            right = right.max(r.x + r.w);
            bottom = bottom.max(r.y + r.h);
            if word.uncertain {
                h.confidence = "low"
            }
        }
        if right <= x || bottom <= y {
            return Err("Invalid OCR location");
        }
        h.area = Some(Rect {
            x,
            y,
            w: right - x,
            h: bottom - y,
        });
        hits.push(h);
        if hits.len() > 1000 {
            return Err("OCR finding limit");
        }
    }
    Ok(())
}
fn parse_words(tsv: &str, width: u32, height: u32) -> Result<Vec<Finding>> {
    let mut hits = Vec::new();
    let mut words = Vec::new();
    let mut line = String::new();
    let mut key = None;
    for row in tsv.lines().filter(|l| l.starts_with("5\t")) {
        let cols: Vec<_> = row.splitn(12, '\t').collect();
        if cols.len() != 12 {
            return Err("Invalid OCR word");
        }
        let num = |i: usize| cols[i].parse::<u32>().map_err(|_| "Invalid coordinate");
        let next = Some((num(1)?, num(2)?, num(3)?, num(4)?));
        if next != key {
            collect_line(&line, &words, &mut hits)?;
            line.clear();
            words.clear();
            key = next;
        }
        if words.len() > 4096 {
            return Err("OCR line limit");
        }
        let left = num(6)?;
        let top = num(7)?;
        let x = left.saturating_sub(5);
        let y = top.saturating_sub(5);
        let right = left.saturating_add(num(8)?).saturating_add(5).min(width);
        let bottom = top.saturating_add(num(9)?).saturating_add(5).min(height);
        if right <= x || bottom <= y {
            return Err("Invalid OCR box");
        }
        if !line.is_empty() {
            line.push(' ')
        }
        let start = line.len();
        line.push_str(cols[11]);
        words.push(Word {
            start,
            end: line.len(),
            area: Rect {
                x,
                y,
                w: right - x,
                h: bottom - y,
            },
            uncertain: !cols[10].parse::<f32>().is_ok_and(|n| n >= 85.),
        });
    }
    collect_line(&line, &words, &mut hits)?;
    Ok(hits)
}
#[test]
fn words_share_box_only_across_matching_span() {
    let tsv="5\t1\t1\t1\t1\t1\t0\t0\t45\t20\t99\tpassword:\n5\t1\t1\t1\t1\t2\t62\t0\t38\t20\t74\tfictional";
    let hits = parse_words(tsv, 100, 20).unwrap();
    assert_eq!(
        hits[0].area,
        Some(Rect {
            x: 57,
            y: 0,
            w: 43,
            h: 20
        })
    );
    assert_eq!(hits[0].confidence, "low");
}

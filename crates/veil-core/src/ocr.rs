use super::*;
pub fn run(
    program: &str,
    args: &[&str],
    data: &mut dyn Read,
    cancel: &AtomicBool,
) -> Result<String> {
    crate::process::run(std::process::Command::new(program).args(args), data, cancel)
}
pub fn scan(img: &RgbaImage, limits: &ScanLimits, cancel: &AtomicBool) -> Result<Vec<Finding>> {
    let text = run(
        "tesseract",
        &["stdin", "stdout", "-l", "eng", "--psm", "6", "tsv"],
        &mut png(img)?.as_slice(),
        cancel,
    )?;
    if !text.starts_with("level\t") {
        return Err(Error::InvalidOcrOutput);
    }
    parse_words(&text, img.width(), img.height(), limits)
}

struct Word {
    start: usize,
    end: usize,
    area: Rect,
    uncertain: bool,
}
fn collect_line(
    text: &str,
    words: &[Word],
    hits: &mut Vec<Finding>,
    limits: &ScanLimits,
) -> Result<()> {
    for mut h in detect::find(text, limits) {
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
            return Err(Error::InvalidOcrLocation);
        }
        h.area = Some(Rect {
            x,
            y,
            w: right - x,
            h: bottom - y,
        });
        hits.push(h);
        if hits.len() > limits.max_findings {
            return Err(Error::OcrFindingLimit);
        }
    }
    Ok(())
}
fn parse_words(tsv: &str, width: u32, height: u32, limits: &ScanLimits) -> Result<Vec<Finding>> {
    let mut hits = Vec::new();
    let mut words = Vec::new();
    let mut line = String::new();
    let mut key = None;
    for row in tsv.lines().filter(|l| l.starts_with("5\t")) {
        let cols: Vec<_> = row.splitn(12, '\t').collect();
        if cols.len() != 12 {
            return Err(Error::InvalidOcrWord);
        }
        let num = |i: usize| cols[i].parse::<u32>().map_err(|_| Error::InvalidCoordinate);
        let next = Some((num(1)?, num(2)?, num(3)?, num(4)?));
        if next != key {
            collect_line(&line, &words, &mut hits, limits)?;
            line.clear();
            words.clear();
            key = next;
        }
        if words.len() > 4096 {
            return Err(Error::OcrLineLimit);
        }
        let left = num(6)?;
        let top = num(7)?;
        let x = left.saturating_sub(5);
        let y = top.saturating_sub(5);
        let right = left.saturating_add(num(8)?).saturating_add(5).min(width);
        let bottom = top.saturating_add(num(9)?).saturating_add(5).min(height);
        if right <= x || bottom <= y {
            return Err(Error::InvalidOcrBox);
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
    collect_line(&line, &words, &mut hits, limits)?;
    Ok(hits)
}
#[test]
fn words_share_box_only_across_matching_span() {
    let tsv="5\t1\t1\t1\t1\t1\t0\t0\t45\t20\t99\tpassword:\n5\t1\t1\t1\t1\t2\t62\t0\t38\t20\t74\tfictional";
    let hits = parse_words(tsv, 100, 20, &ScanLimits::default()).unwrap();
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

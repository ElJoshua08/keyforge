//! The rotation-interval picker.

use crate::vault::MAX_ROTATE_DAYS;

/// The intervals offered, in days, plus "never" at index zero.
///
/// A list rather than a free-typed number: the useful answers are a handful of
/// conventional periods, and stepping through them is faster than typing while
/// making a nonsense value impossible to enter.
const CHOICES: [u32; 8] = [0, 7, 14, 30, 60, 90, 180, 365];

pub struct RotateForm {
    index: usize,
    pub name: String,
}

impl RotateForm {
    /// Opens on whatever the entry is set to, or the nearest offered interval if
    /// it was set to something else (by the CLI, which accepts any number).
    pub fn for_entry(name: &str, current: Option<u32>) -> Self {
        let days = current.unwrap_or(0);
        let index = CHOICES
            .iter()
            .enumerate()
            .min_by_key(|(_, choice)| choice.abs_diff(days))
            .map(|(i, _)| i)
            .unwrap_or(0);

        Self {
            index,
            name: name.to_string(),
        }
    }

    /// `delta` is +1 or -1. Clamps rather than wrapping, so holding an arrow key
    /// settles at an end instead of cycling back past "never".
    pub fn adjust(&mut self, delta: i32) {
        let next = self.index as i32 + delta;
        self.index = next.clamp(0, CHOICES.len() as i32 - 1) as usize;
    }

    pub fn clear(&mut self) {
        self.index = 0;
    }

    /// The chosen interval. `None` is "never".
    pub fn days(&self) -> Option<u32> {
        match CHOICES[self.index] {
            0 => None,
            days => Some(days.min(MAX_ROTATE_DAYS)),
        }
    }

    pub fn label(&self) -> String {
        match self.days() {
            None => "never".to_string(),
            Some(days) => format!("every {days} days"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_on_the_current_setting() {
        assert_eq!(RotateForm::for_entry("k", Some(90)).days(), Some(90));
        assert_eq!(RotateForm::for_entry("k", None).days(), None);
    }

    #[test]
    fn an_unlisted_interval_opens_on_the_nearest_one() {
        // The CLI accepts any number in range, so the picker has to cope with a
        // value it does not itself offer rather than silently resetting to
        // never.
        assert_eq!(RotateForm::for_entry("k", Some(100)).days(), Some(90));
        assert_eq!(RotateForm::for_entry("k", Some(1)).days(), None);
        assert_eq!(RotateForm::for_entry("k", Some(5)).days(), Some(7));
    }

    #[test]
    fn adjusting_clamps_at_both_ends() {
        let mut form = RotateForm::for_entry("k", None);
        for _ in 0..50 {
            form.adjust(-1);
        }
        assert_eq!(form.days(), None, "ran off the bottom");

        for _ in 0..50 {
            form.adjust(1);
        }
        assert_eq!(form.days(), Some(365), "ran off the top");
        assert!(form.days().unwrap() <= MAX_ROTATE_DAYS);
    }

    #[test]
    fn never_is_reachable_directly() {
        let mut form = RotateForm::for_entry("k", Some(365));
        form.clear();
        assert_eq!(form.days(), None);
        assert_eq!(form.label(), "never");
    }
}

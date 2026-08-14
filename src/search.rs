//! Fuzzy search over vault metadata.
//!
//! Backed by `nucleo-matcher`, the matcher behind Helix's picker. The index is
//! built once when the vault loads and rescored on every keystroke; at ten
//! thousand entries a full rescore is well under a millisecond, which is what
//! keeps the TUI list feeling instant rather than debounced.
//!
//! **Secrets are never indexed.** [`Entry::haystack`](crate::vault::Entry::haystack)
//! supplies names, tags, and kinds only, so no query is ever compared against
//! key material.

use nucleo_matcher::pattern::{CaseMatching, Normalization, Pattern};
use nucleo_matcher::{Config, Matcher, Utf32Str};

use crate::vault::Entry;

/// One search hit: an index into the entry list, plus its score.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hit {
    pub index: usize,
    pub score: u32,
}

/// A prebuilt haystack for a set of entries.
pub struct SearchIndex {
    haystacks: Vec<String>,
    matcher: Matcher,
    /// Scratch buffer reused by `Utf32Str::new` so scoring does not allocate per
    /// candidate per keystroke.
    buf: Vec<char>,
}

impl SearchIndex {
    pub fn build(entries: &[Entry]) -> Self {
        Self {
            haystacks: entries.iter().map(Entry::haystack).collect(),
            matcher: Matcher::new(Config::DEFAULT),
            buf: Vec::new(),
        }
    }

    /// Rebuilds the index after the entry list changes.
    pub fn rebuild(&mut self, entries: &[Entry]) {
        self.haystacks.clear();
        self.haystacks.extend(entries.iter().map(Entry::haystack));
    }

    pub fn len(&self) -> usize {
        self.haystacks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.haystacks.is_empty()
    }

    /// Scores every entry against `query`, best first.
    ///
    /// An empty query matches everything with a score of zero, preserving the
    /// caller's original order — that is what the TUI shows before you type.
    pub fn search(&mut self, query: &str) -> Vec<Hit> {
        if query.trim().is_empty() {
            return (0..self.haystacks.len())
                .map(|index| Hit { index, score: 0 })
                .collect();
        }

        // Smart case: a lowercase query matches anything, a query with an
        // uppercase letter in it becomes case-sensitive. Same convention as
        // ripgrep, so it should already be in your fingers.
        let pattern = Pattern::parse(query, CaseMatching::Smart, Normalization::Smart);

        let mut hits: Vec<Hit> = Vec::new();
        for (index, haystack) in self.haystacks.iter().enumerate() {
            let utf32 = Utf32Str::new(haystack, &mut self.buf);
            if let Some(score) = pattern.score(utf32, &mut self.matcher) {
                hits.push(Hit { index, score });
            }
        }

        // Highest score first; ties fall back to index so the order is stable
        // across keystrokes and the selection does not jump around.
        hits.sort_by(|a, b| b.score.cmp(&a.score).then(a.index.cmp(&b.index)));
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::{Alphabet, GenSpec, SecureRng, generate};
    use crate::vault::Entry;

    fn entries(names: &[&str]) -> Vec<Entry> {
        let mut rng = SecureRng::new().unwrap();
        names
            .iter()
            .map(|name| {
                let generated = generate(
                    &mut rng,
                    &GenSpec::Random {
                        len: 32,
                        alphabet: Alphabet::Base64Url,
                        exclude_ambiguous: false,
                        prefix: None,
                    },
                )
                .unwrap();
                Entry::from_generated(&mut rng, *name, &generated).unwrap()
            })
            .collect()
    }

    fn names(entries: &[Entry], hits: &[Hit]) -> Vec<String> {
        hits.iter().map(|h| entries[h.index].name.clone()).collect()
    }

    #[test]
    fn an_empty_query_returns_everything_in_order() {
        let list = entries(&["alpha", "beta", "gamma"]);
        let mut index = SearchIndex::build(&list);
        let hits = index.search("");
        assert_eq!(names(&list, &hits), vec!["alpha", "beta", "gamma"]);
    }

    #[test]
    fn matches_are_fuzzy_and_ranked() {
        let list = entries(&["stripe-prod", "stripe-test", "supabase-service-role"]);
        let mut index = SearchIndex::build(&list);

        let hits = index.search("stripe");
        assert_eq!(hits.len(), 2);
        assert!(names(&list, &hits).iter().all(|n| n.starts_with("stripe")));

        // Non-contiguous subsequence still matches.
        let hits = index.search("sprod");
        assert_eq!(names(&list, &hits).first().unwrap(), "stripe-prod");
    }

    #[test]
    fn smart_case_narrows_when_the_query_has_uppercase() {
        let list = entries(&["github-token", "GITLAB-token"]);
        let mut index = SearchIndex::build(&list);

        assert_eq!(index.search("git").len(), 2, "lowercase matches both");
        assert_eq!(
            names(&list, &index.search("GIT")),
            vec!["GITLAB-token"],
            "uppercase should be case-sensitive"
        );
    }

    #[test]
    fn tags_and_kinds_are_searchable() {
        let mut list = entries(&["nameless"]);
        list[0].tags = vec!["billing".into()];
        let mut index = SearchIndex::build(&list);

        assert_eq!(index.search("billing").len(), 1);
        assert_eq!(index.search("random").len(), 1, "kind should be searchable");
    }

    #[test]
    fn secrets_are_not_searchable() {
        let list = entries(&["some-key"]);
        let secret = list[0].secret.expose().to_string();
        let mut index = SearchIndex::build(&list);

        // Querying the literal secret must not find the entry that holds it.
        assert!(
            index.search(&secret).is_empty(),
            "secret material reachable through search"
        );
    }

    #[test]
    fn retired_secrets_are_not_searchable() {
        // The mirror of the test above, for the generation kept behind after a
        // roll. A retained secret is still live somewhere until the user has
        // finished cutting over, so it deserves the same treatment as the
        // current one.
        let mut rng = crate::keygen::SecureRng::new().unwrap();
        let mut list = entries(&["some-key"]);
        let retired = list[0].secret.expose().to_string();

        let generated = generate(
            &mut rng,
            &GenSpec::Random {
                len: 32,
                alphabet: Alphabet::Base64Url,
                exclude_ambiguous: false,
                prefix: None,
            },
        )
        .unwrap();
        list[0].roll_to_generated(&generated, true).unwrap();

        let mut index = SearchIndex::build(&list);
        assert!(
            index.search(&retired).is_empty(),
            "a retired secret is reachable through search"
        );
    }

    #[test]
    fn no_match_returns_nothing() {
        let list = entries(&["alpha", "beta"]);
        let mut index = SearchIndex::build(&list);
        assert!(index.search("zzzzqqq").is_empty());
    }

    #[test]
    fn rebuild_tracks_the_entry_list() {
        let list = entries(&["one"]);
        let mut index = SearchIndex::build(&list);
        assert_eq!(index.len(), 1);

        let bigger = entries(&["one", "two", "three"]);
        index.rebuild(&bigger);
        assert_eq!(index.len(), 3);
        assert_eq!(index.search("").len(), 3);
    }
}

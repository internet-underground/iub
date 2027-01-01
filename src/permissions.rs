use crate::Config;
use serenity::all::RoleId;
pub fn role(c: &Config, roles: &[RoleId]) -> &'static str {
    if roles.contains(&RoleId::new(c.administrator)) {
        "administrator"
    } else if roles.contains(&RoleId::new(c.moderator)) {
        "moderator"
    } else {
        "member"
    }
}
pub fn administrator(role: &str, owner: bool, admin: bool) -> bool {
    owner || (role == "administrator" && admin)
}
pub fn can_revoke(c: &Config, role: &str, owner: bool, granted: bool) -> bool {
    c.admin_revoke && administrator(role, owner, granted)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn privilege_boundaries() {
        let mut c = Config::fixture();
        let admin = RoleId::new(c.administrator);
        let moderator = RoleId::new(c.moderator);
        assert_eq!(role(&c, &[moderator, admin]), "administrator");
        assert!(!can_revoke(&c, "administrator", true, true));
        assert!(administrator("administrator", false, true));
        assert!(administrator("member", true, false));
        assert!(!administrator("moderator", false, true));
        assert!(!administrator("administrator", false, false));
        c.admin_revoke = true;
        assert!(!can_revoke(&c, "administrator", false, false));
        assert!(!can_revoke(&c, role(&c, &[moderator]), false, true));
        assert!(can_revoke(&c, role(&c, &[admin]), false, true));
        assert!(can_revoke(&c, "member", true, false));
    }
}

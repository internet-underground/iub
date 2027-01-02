use crate::Config;
use serenity::all::RoleId;
pub fn role(c: &Config, roles: &[RoleId], granted: bool) -> &'static str {
    if granted
        && c.administrator
            .is_none_or(|id| roles.contains(&RoleId::new(id)))
    {
        "administrator"
    } else if c
        .moderator
        .is_some_and(|id| roles.contains(&RoleId::new(id)))
    {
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
        let admin = RoleId::new(c.administrator.unwrap());
        let moderator = RoleId::new(c.moderator.unwrap());
        assert_eq!(role(&c, &[moderator, admin], true), "administrator");
        assert!(!can_revoke(&c, "administrator", true, true));
        assert!(administrator("administrator", false, true));
        assert!(administrator("member", true, false));
        assert!(!administrator("moderator", false, true));
        assert!(!administrator("administrator", false, false));
        c.admin_revoke = true;
        assert!(!can_revoke(&c, "administrator", false, false));
        assert!(!can_revoke(&c, role(&c, &[moderator], true), false, true));
        assert!(can_revoke(&c, role(&c, &[admin], true), false, true));
        assert!(can_revoke(&c, "member", true, false));
        c.administrator = None;
        c.moderator = None;
        assert_eq!(role(&c, &[], false), "member");
        assert_eq!(role(&c, &[moderator], true), "administrator");
        assert!(!can_revoke(&c, role(&c, &[admin], false), false, false));
    }
}

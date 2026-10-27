from app.models import User
from app.rbac import permissions_for
from app.schemas import MeOut, UserOut


def user_out(user: User) -> UserOut:
    return UserOut(
        id=user.id,
        email=user.email,
        name=user.name,
        role=user.role,
        is_active=user.is_active,
        has_password=user.password_hash is not None,
        sso_linked=user.oidc_subject is not None,
        last_login_at=user.last_login_at,
        created_at=user.created_at,
    )


def me_out(user: User) -> MeOut:
    return MeOut(
        **user_out(user).model_dump(),
        permissions=sorted(permissions_for(user.role)),
    )

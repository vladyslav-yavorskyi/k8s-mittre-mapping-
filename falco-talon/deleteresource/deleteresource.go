// Package deleteresource implements the kubernetes:deleteresource actionner
// for Falco Talon 0.3.0. It deletes control-plane objects (CronJobs, Jobs,
// ClusterRoleBindings, RoleBindings) referenced by k8s_audit events, which
// carry no pod and therefore cannot be handled by the built-in actionners.
package deleteresource

import (
	"context"
	"errors"
	"fmt"

	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"github.com/falcosecurity/falco-talon/internal/events"
	k8s "github.com/falcosecurity/falco-talon/internal/kubernetes/client"
	"github.com/falcosecurity/falco-talon/internal/models"
	"github.com/falcosecurity/falco-talon/internal/rules"
	"github.com/falcosecurity/falco-talon/utils"
)

const (
	Name          string = "deleteresource"
	Category      string = "kubernetes"
	Description   string = "Delete a control-plane resource (CronJob, ClusterRoleBinding, ...) referenced by a k8s_audit event, with role and user filters"
	Source        string = "k8s_audit"
	Continue      bool   = false
	UseContext    bool   = false
	AllowOutput   bool   = false
	RequireOutput bool   = false
	Permissions   string = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: falco-talon
rules:
- apiGroups:
  - batch
  resources:
  - cronjobs
  - jobs
  verbs:
  - get
  - list
  - delete
- apiGroups:
  - rbac.authorization.k8s.io
  resources:
  - clusterrolebindings
  - rolebindings
  verbs:
  - get
  - list
  - delete
`
	Example string = `- action: Delete cluster-admin binding
  actionner: kubernetes:deleteresource
  parameters:
    allowed_resources:
      - clusterrolebindings
    required_role_ref: cluster-admin
    trusted_users:
      - kubernetes-admin
`
)

var RequiredOutputFields = []string{"ka.target.resource", "ka.target.name"}

var mandatoryProtectedNamespaces = []string{"kube-system", "kube-public", "kube-node-lease", "falco"}

var defaultAllowedResources = []string{"cronjobs", "jobs", "clusterrolebindings", "rolebindings"}

type Parameters struct {
	AllowedResources    []string `mapstructure:"allowed_resources" validate:"omitempty"`
	ProtectedNamespaces []string `mapstructure:"protected_namespaces" validate:"omitempty"`
	// Delete a (Cluster)RoleBinding only if roleRef.name matches. Empty = no filter.
	RequiredRoleRef string `mapstructure:"required_role_ref" validate:"omitempty"`
	// Skip deletion when ka.user.name is on this list.
	TrustedUsers []string `mapstructure:"trusted_users" validate:"omitempty"`
}

type Actionner struct{}

func Register() *Actionner {
	return new(Actionner)
}

func (a Actionner) Init() error {
	return k8s.Init()
}

func (a Actionner) Information() models.Information {
	return models.Information{
		Name:                 Name,
		FullName:             Category + ":" + Name,
		Category:             Category,
		Description:          Description,
		Source:               Source,
		RequiredOutputFields: RequiredOutputFields,
		Permissions:          Permissions,
		Example:              Example,
		Continue:             Continue,
		AllowOutput:          AllowOutput,
		RequireOutput:        RequireOutput,
	}
}

func (a Actionner) Parameters() models.Parameters {
	return Parameters{
		AllowedResources:    defaultAllowedResources,
		ProtectedNamespaces: nil,
		RequiredRoleRef:     "",
		TrustedUsers:        nil,
	}
}

// Checks is empty on purpose: k8s_audit events for these objects carry no pod.
func (a Actionner) Checks(_ *events.Event, _ *rules.Action) error {
	return nil
}

func (a Actionner) Run(event *events.Event, action *rules.Action) (utils.LogLine, *models.Data, error) {
	resource := fieldStr(event, "ka.target.resource")
	name := fieldStr(event, "ka.target.name")
	namespace := fieldStr(event, "ka.target.namespace")
	verb := fieldStr(event, "ka.verb")
	user := fieldStr(event, "ka.user.name")

	objects := map[string]string{
		"resource":  resource,
		"name":      name,
		"namespace": namespace,
		"verb":      verb,
		"user":      user,
	}

	var parameters Parameters
	if err := utils.DecodeParams(action.GetParameters(), &parameters); err != nil {
		return utils.LogLine{Objects: objects, Error: err.Error(), Status: utils.FailureStr}, nil, err
	}

	allowed := parameters.AllowedResources
	if len(allowed) == 0 {
		allowed = defaultAllowedResources
	}
	protected := append(append([]string{}, mandatoryProtectedNamespaces...), parameters.ProtectedNamespaces...)

	if resource == "" || name == "" {
		err := errors.New("event missing ka.target.resource or ka.target.name")
		return utils.LogLine{Objects: objects, Error: err.Error(), Status: utils.FailureStr}, nil, err
	}
	if !contains(allowed, resource) {
		return logIgnored(objects, fmt.Sprintf("resource '%v' is not in the allowlist", resource)), nil, nil
	}
	if namespace != "" && contains(protected, namespace) {
		return logIgnored(objects, fmt.Sprintf("namespace '%v' is protected", namespace)), nil, nil
	}
	if user != "" && contains(parameters.TrustedUsers, user) {
		return logIgnored(objects, fmt.Sprintf("user '%v' is trusted, creation allowed", user)), nil, nil
	}

	gvr, ok := gvrFor(resource)
	if !ok {
		err := fmt.Errorf("unsupported resource %q", resource)
		return utils.LogLine{Objects: objects, Error: err.Error(), Status: utils.FailureStr}, nil, err
	}

	client := k8s.GetClient()
	if client.RestConfig == nil {
		err := errors.New("talon RestConfig is nil")
		return utils.LogLine{Objects: objects, Error: err.Error(), Status: utils.FailureStr}, nil, err
	}
	dyn, err := dynamic.NewForConfig(client.RestConfig)
	if err != nil {
		return utils.LogLine{Objects: objects, Error: err.Error(), Status: utils.FailureStr}, nil, err
	}
	ctx := context.Background()

	// Metadata-level audit events do not include roleRef, so read it from the API.
	if parameters.RequiredRoleRef != "" && (resource == "clusterrolebindings" || resource == "rolebindings") {
		var obj *unstructured.Unstructured
		if namespace == "" {
			obj, err = dyn.Resource(gvr).Get(ctx, name, metav1.GetOptions{})
		} else {
			obj, err = dyn.Resource(gvr).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
		}
		if err != nil {
			if k8serrors.IsNotFound(err) {
				return logIgnored(objects, "object already gone before role check"), nil, nil
			}
			return utils.LogLine{Objects: objects, Error: err.Error(), Status: utils.FailureStr}, nil, err
		}
		roleName, found, _ := unstructured.NestedString(obj.Object, "roleRef", "name")
		objects["roleRef"] = roleName
		if !found || roleName != parameters.RequiredRoleRef {
			return logIgnored(objects, fmt.Sprintf("roleRef '%v' != required '%v'", roleName, parameters.RequiredRoleRef)), nil, nil
		}
	}

	gracePeriodSeconds := int64(0)
	opts := metav1.DeleteOptions{GracePeriodSeconds: &gracePeriodSeconds}
	if namespace == "" {
		err = dyn.Resource(gvr).Delete(ctx, name, opts)
	} else {
		err = dyn.Resource(gvr).Namespace(namespace).Delete(ctx, name, opts)
	}
	if err != nil && !k8serrors.IsNotFound(err) {
		return utils.LogLine{Objects: objects, Error: err.Error(), Status: utils.FailureStr}, nil, err
	}

	return utils.LogLine{
		Objects: objects,
		Output:  fmt.Sprintf("the %v '%v' (namespace='%v') has been deleted", resource, name, namespace),
		Status:  utils.SuccessStr,
	}, nil, nil
}

func (a Actionner) CheckParameters(action *rules.Action) error {
	var parameters Parameters
	if err := utils.DecodeParams(action.GetParameters(), &parameters); err != nil {
		return err
	}
	for _, r := range parameters.AllowedResources {
		if _, ok := gvrFor(r); !ok {
			return fmt.Errorf("deleteresource: unsupported resource in allowed_resources: %q", r)
		}
	}
	return utils.ValidateStruct(parameters)
}

func gvrFor(resource string) (schema.GroupVersionResource, bool) {
	switch resource {
	case "cronjobs":
		return schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "cronjobs"}, true
	case "jobs":
		return schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}, true
	case "clusterrolebindings":
		return schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterrolebindings"}, true
	case "rolebindings":
		return schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "rolebindings"}, true
	default:
		return schema.GroupVersionResource{}, false
	}
}

func fieldStr(event *events.Event, key string) string {
	if event == nil {
		return ""
	}
	if v, ok := event.OutputFields[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func logIgnored(objects map[string]string, reason string) utils.LogLine {
	return utils.LogLine{Objects: objects, Status: "ignored", Output: reason}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
